import re
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.ingest.decoder import decode_packet
from backend.ingest.reader import read_raw_packet
from backend.models import IOCEntry, Packet, Session, SignatureRule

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
    return {"capture_id": capture_id, "matched_sessions": matched_sessions, "hits": hits}
