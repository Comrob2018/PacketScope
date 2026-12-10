from datetime import datetime, timezone
import json
import re
from typing import Optional
import uuid
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
import httpx
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.ingest.decoder import compute_flow_id, decode_packet
from backend.ingest.reader import read_raw_packet
from backend.models import Capture, CaseRule, IOCEntry, Packet, Session, SignatureRule, WebhookConfig

router = APIRouter(prefix="/api/intel", tags=["intel"])


class IOCIn(BaseModel):
    ioc_type: str  # ip, domain, ja3, sha256
    value: str
    label: str = "ioc"
    severity: str = "high"


class RuleIn(BaseModel):
    name: str
    pattern: str
    pattern_type: str = "contains"  # contains, regex, hex
    severity: str = "medium"
    enabled: bool = True


@router.get("/iocs")
def list_iocs(db: DbSession = Depends(get_db)):
    rows = db.query(IOCEntry).order_by(IOCEntry.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "ioc_type": r.ioc_type,
            "value": r.value,
            "label": r.label,
            "severity": r.severity,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/iocs", status_code=201)
def create_ioc(item: IOCIn, db: DbSession = Depends(get_db)):
    if item.ioc_type not in ("ip", "domain", "ja3", "sha256"):
        raise HTTPException(status_code=400, detail="ioc_type must be ip, domain, ja3, or sha256")
    row = IOCEntry(
        ioc_type=item.ioc_type,
        value=item.value.strip(),
        label=item.label.strip(),
        severity=item.severity,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "ioc_type": row.ioc_type,
        "value": row.value,
        "label": row.label,
        "severity": row.severity,
    }


@router.delete("/iocs/{ioc_id}", status_code=204)
def delete_ioc(ioc_id: int, db: DbSession = Depends(get_db)):
    row = db.query(IOCEntry).filter(IOCEntry.id == ioc_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="IOC not found")
    db.delete(row)
    db.commit()
    return None


@router.get("/rules")
def list_rules(db: DbSession = Depends(get_db)):
    rows = db.query(SignatureRule).order_by(SignatureRule.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "pattern": r.pattern,
            "pattern_type": r.pattern_type,
            "severity": r.severity,
            "enabled": r.enabled,
        }
        for r in rows
    ]


@router.post("/rules", status_code=201)
def create_rule(item: RuleIn, db: DbSession = Depends(get_db)):
    if item.pattern_type not in ("contains", "regex", "hex"):
        raise HTTPException(status_code=400, detail="pattern_type must be contains, regex, or hex")
    if item.pattern_type == "regex":
        try:
            re.compile(item.pattern)
        except re.error as exc:
            raise HTTPException(status_code=400, detail=f"Invalid regex: {exc}") from exc
    if item.pattern_type == "hex":
        try:
            bytes.fromhex(item.pattern.replace(" ", ""))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid hex pattern: {exc}") from exc

    row = SignatureRule(
        name=item.name.strip(),
        pattern=item.pattern,
        pattern_type=item.pattern_type,
        severity=item.severity,
        enabled=item.enabled,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "name": row.name,
        "pattern": row.pattern,
        "pattern_type": row.pattern_type,
        "severity": row.severity,
        "enabled": row.enabled,
    }


@router.delete("/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: int, db: DbSession = Depends(get_db)):
    row = db.query(SignatureRule).filter(SignatureRule.id == rule_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(row)
    db.commit()
    return None


@router.post("/scan/{capture_id}")
def scan_capture_intel(capture_id: int, db: DbSession = Depends(get_db)):
    from backend.models import Capture

    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")

    iocs = db.query(IOCEntry).all()
    rules = db.query(SignatureRule).filter(SignatureRule.enabled.is_(True)).all()
    sessions = db.query(Session).filter(Session.capture_id == capture_id).all()

    ioc_ips = {r.value.lower() for r in iocs if r.ioc_type == "ip"}
    ioc_domains = {r.value.lower() for r in iocs if r.ioc_type == "domain"}
    ioc_ja3s = {r.value.lower() for r in iocs if r.ioc_type == "ja3"}

    compiled_rules = []
    for r in rules:
        if r.pattern_type == "regex":
            compiled_rules.append((r.name, "regex", re.compile(r.pattern.encode("utf-8", errors="ignore"), re.IGNORECASE)))
        elif r.pattern_type == "hex":
            compiled_rules.append((r.name, "bytes", bytes.fromhex(r.pattern.replace(" ", ""))))
        else:
            compiled_rules.append((r.name, "bytes", r.pattern.encode("utf-8", errors="ignore")))

    matched_sessions = 0
    hits: list[dict] = []

    for sess in sessions:
        meta = dict(sess.metadata_json or {})
        tags = list(meta.get("tags", []))
        sess_hits: list[str] = []

        if (sess.src_ip and sess.src_ip.lower() in ioc_ips) or (sess.dst_ip and sess.dst_ip.lower() in ioc_ips):
            sess_hits.append("ioc:ip")
        for dom in meta.get("dns_queries", []) + meta.get("http_hosts", []) + meta.get("tls_snis", []):
            if dom.lower() in ioc_domains:
                sess_hits.append(f"ioc:domain:{dom}")
        for j in meta.get("tls_ja3", []) + meta.get("tls_ja3s", []):
            if j.lower() in ioc_ja3s:
                sess_hits.append(f"ioc:ja3:{j}")

        if compiled_rules:
            pkts = (
                db.query(Packet)
                .filter(Packet.capture_id == capture_id, Packet.flow_id == sess.flow_id)
                .all()
            )
            stream_buf = bytearray()
            for p in pkts:
                raw = read_raw_packet(capture.file_path, p.raw_offset, p.raw_length)
                dec = decode_packet(raw, linktype=p.linktype)
                if dec.get("app_payload"):
                    stream_buf.extend(dec["app_payload"])
            buf_bytes = bytes(stream_buf)
            for rname, rtype, rpat in compiled_rules:
                if rtype == "regex" and rpat.search(buf_bytes):
                    sess_hits.append(f"rule:{rname}")
                elif rtype == "bytes" and rpat in buf_bytes:
                    sess_hits.append(f"rule:{rname}")

        if sess_hits:
            matched_sessions += 1
            if any(h.startswith("ioc:") for h in sess_hits) and "ioc-match" not in tags:
                tags.append("ioc-match")
            for h in sess_hits:
                if h.startswith("rule:") and h not in tags:
                    tags.append(h)
            meta["tags"] = tags
            sess.metadata_json = meta
            hits.append({"session_id": sess.id, "flow_id": sess.flow_id, "hits": sess_hits})

    db.commit()

    from backend.config import RUNTIME_SETTINGS
    if hits and RUNTIME_SETTINGS.get("auto_case_on_ingest"):
        from backend.api.cases import auto_triage_capture
        auto_triage_capture(db, capture_id)

    # Dispatch webhooks if hits found
    if hits:
        hooks = db.query(WebhookConfig).filter(WebhookConfig.enabled.is_(True)).all()
        for h in hooks:
            try:
                httpx.post(h.url, json={"event": "intel_scan", "capture_id": capture_id, "matched_sessions": matched_sessions, "hits": hits[:25]}, timeout=2.0)
            except Exception:
                pass

    return {"capture_id": capture_id, "matched_sessions": matched_sessions, "hits": hits}


@router.get("/stix")
def export_stix_bundle(db: DbSession = Depends(get_db)):
    iocs = db.query(IOCEntry).all()
    objects = []
    for r in iocs:
        if r.ioc_type == "ip":
            pattern = f"[ipv4-addr:value = '{r.value}']"
        elif r.ioc_type == "domain":
            pattern = f"[domain-name:value = '{r.value}']"
        elif r.ioc_type == "sha256":
            pattern = f"[file:hashes.'SHA-256' = '{r.value}']"
        else:
            pattern = f"[x-tls-ja3:value = '{r.value}']"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{r.ioc_type}:{r.value}')}",
                "created": r.created_at.isoformat(),
                "modified": r.created_at.isoformat(),
                "name": r.label,
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": r.created_at.isoformat(),
            }
        )
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


class WebhookIn(BaseModel):
    url: str
    events: str = "ioc-match,metasploit-port,ics-write,beaconing-suspect"
    enabled: bool = True


@router.get("/webhooks")
def list_webhooks(db: DbSession = Depends(get_db)):
    rows = db.query(WebhookConfig).order_by(WebhookConfig.created_at.desc()).all()
    return [{"id": r.id, "url": r.url, "events": r.events, "enabled": r.enabled} for r in rows]


@router.post("/webhooks", status_code=201)
def create_webhook(item: WebhookIn, db: DbSession = Depends(get_db)):
    row = WebhookConfig(url=item.url.strip(), events=item.events, enabled=item.enabled)
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "url": row.url, "events": row.events, "enabled": row.enabled}


@router.delete("/webhooks/{hook_id}", status_code=204)
def delete_webhook(hook_id: int, db: DbSession = Depends(get_db)):
    row = db.query(WebhookConfig).filter(WebhookConfig.id == hook_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Webhook not found")
    db.delete(row)
    db.commit()
    return None


@router.post("/import-logs")
async def import_suricata_zeek_logs(file: UploadFile = File(...), db: DbSession = Depends(get_db)):
    raw = (await file.read()).decode("utf-8", errors="replace")
    cap = Capture(
        filename=file.filename or "imported_logs.json",
        file_path="",
        file_size=len(raw),
        file_format="eve/zeek",
        status="completed",
    )
    db.add(cap)
    db.commit()
    db.refresh(cap)

    imported_sessions = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        src_ip = obj.get("src_ip") or obj.get("id.orig_h")
        dst_ip = obj.get("dest_ip") or obj.get("dst_ip") or obj.get("id.resp_h")
        src_port = obj.get("src_port") or obj.get("id.orig_p")
        dst_port = obj.get("dest_port") or obj.get("dst_port") or obj.get("id.resp_p")
        proto = str(obj.get("proto") or "TCP").upper()
        ts = datetime.now(timezone.utc)
        tags = ["imported-log"]
        if obj.get("event_type") == "alert" or obj.get("alert"):
            tags.append("suricata-alert")
        sess = Session(
            capture_id=cap.id,
            flow_id=compute_flow_id(src_ip, src_port, dst_ip, dst_port, proto),
            first_seen=ts,
            last_seen=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
            packet_count=int(obj.get("flow", {}).get("pkts_toserver", 1) or 1),
            byte_count=int(obj.get("flow", {}).get("bytes_toserver", 0) or 0),
            duration=0.0,
            service=str(obj.get("app_proto") or obj.get("service") or proto).upper(),
            metadata_json={"tags": tags, "log_source": file.filename},
        )
        imported_sessions.append(sess)

    if imported_sessions:
        db.bulk_save_objects(imported_sessions)
    cap.session_count = len(imported_sessions)
    db.commit()
    return {"capture_id": cap.id, "imported_sessions": len(imported_sessions)}


STARTER_RULES = [
    {"name": "webshell_cmd_param", "pattern": r"(cmd=|exec\(|system\(|powershell\s+-enc)", "pattern_type": "regex", "severity": "high"},
    {"name": "pe_executable_magic", "pattern": "4d 5a 90 00", "pattern_type": "hex", "severity": "medium"},
    {"name": "suspicious_script_ua", "pattern": r"User-Agent:\s*(curl|python-requests|Wget|PowerShell)", "pattern_type": "regex", "severity": "low"},
    {"name": "cleartext_basic_auth", "pattern": "Authorization: Basic ", "pattern_type": "contains", "severity": "high"},
    {"name": "elf_binary_magic", "pattern": "7f 45 4c 46", "pattern_type": "hex", "severity": "medium"},
]

STARTER_PLAYBOOKS = [
    {"name": "ICS Unauthorized Write", "match_tag": "ics-write", "severity": "critical", "case_title_template": "OT Alert: {tag} on {dst_ip}", "auto_legal_hold": True, "notify_webhook": True},
    {"name": "External Access to OT Asset", "match_tag": "ics-ot,external-src", "severity": "critical", "case_title_template": "External OT Access ({src_ip} -> {dst_ip})", "auto_legal_hold": True, "notify_webhook": True},
    {"name": "Metasploit C2 Port", "match_tag": "metasploit-port", "severity": "critical", "case_title_template": "C2 Alert: Metasploit Port 4444 ({dst_ip})", "auto_legal_hold": True, "notify_webhook": True},
    {"name": "Cleartext Credentials Exposed", "match_tag": "cleartext-creds", "severity": "critical", "case_title_template": "Cleartext Credentials Exposed ({src_ip} -> {dst_ip})", "auto_legal_hold": False, "notify_webhook": True},
    {"name": "Potential Data Exfiltration", "match_tag": "exfil-suspect", "severity": "critical", "case_title_template": "Potential Data Exfiltration ({src_ip} -> {dst_ip})", "auto_legal_hold": True, "notify_webhook": True},
    {"name": "IOC Watchlist Hit", "match_tag": "ioc-match", "severity": "critical", "case_title_template": "IOC Watchlist Hit ({dst_ip})", "auto_legal_hold": True, "notify_webhook": True},
    {"name": "Periodic Beaconing", "match_tag": "beaconing-suspect", "severity": "high", "case_title_template": "Beaconing Suspect: {src_ip} -> {dst_ip}", "auto_legal_hold": False, "notify_webhook": True},
    {"name": "DNS Tunneling Suspect", "match_tag": "high-entropy-dns", "severity": "high", "case_title_template": "DNS Tunneling Suspect ({src_ip})", "auto_legal_hold": False, "notify_webhook": False},
    {"name": "Port Scan Detected", "match_tag": "port-scan", "severity": "medium", "case_title_template": "Port Scan Detected ({src_ip} -> {dst_ip})", "auto_legal_hold": False, "notify_webhook": False},
    {"name": "Self-Signed TLS Certificate", "match_tag": "self-signed-cert", "severity": "medium", "case_title_template": "Self-Signed TLS Certificate ({dst_ip})", "auto_legal_hold": False, "notify_webhook": False},
    {"name": "Expired TLS Certificate", "match_tag": "expired-cert", "severity": "medium", "case_title_template": "Expired TLS Certificate ({dst_ip})", "auto_legal_hold": False, "notify_webhook": False},
    {"name": "Non-Standard Service Port", "match_tag": "non-standard-port", "severity": "medium", "case_title_template": "Non-Standard Service Port ({dst_ip})", "auto_legal_hold": False, "notify_webhook": False},
]


@router.post("/starter-pack")
def load_starter_pack(db: DbSession = Depends(get_db)):
    rules_added = 0
    for r in STARTER_RULES:
        if not db.query(SignatureRule).filter(SignatureRule.name == r["name"]).first():
            db.add(SignatureRule(**r))
            rules_added += 1

    playbooks_added = 0
    for p in STARTER_PLAYBOOKS:
        if not db.query(CaseRule).filter(CaseRule.name == p["name"]).first():
            db.add(CaseRule(**p))
            playbooks_added += 1

    db.commit()
    return {"rules_added": rules_added, "playbooks_added": playbooks_added}
