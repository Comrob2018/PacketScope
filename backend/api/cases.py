from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.filters.lexer import FilterSyntaxError
from backend.filters.parser import parse_display_filter
from backend.models import Capture, Case, CaseItem, CaseRule, Packet, SavedHunt, Session, WebhookConfig

cases_router = APIRouter(prefix="/api/cases", tags=["cases"])
hunts_router = APIRouter(prefix="/api/hunts", tags=["hunts"])

MITRE_TAG_MAP = {
    "port-scan": "T1046 - Network Service Discovery",
    "beaconing-suspect": "T1071 - Application Layer Protocol (Beaconing)",
    "exfil-suspect": "T1041 - Exfiltration Over C2 Channel",
    "ics-write": "T0855 - Unauthorized Command Message (ICS)",
    "metasploit-port": "T1219 - Remote Access Software (Port 4444)",
    "high-entropy-dns": "T1071.004 - DNS Tunneling",
    "cleartext-http": "T1040 - Network Sniffing (Cleartext HTTP)",
    "cleartext-creds": "T1552 - Unsecured Credentials",
    "non-standard-port": "T1571 - Non-Standard Port",
    "self-signed-cert": "T1587.003 - Digital Certificates (Self-Signed)",
    "expired-cert": "T1587.003 - Digital Certificates (Expired)",
}

AUTO_TRIAGE_TAGS = {
    "ics-write",
    "metasploit-port",
    "ioc-match",
    "beaconing-suspect",
    "exfil-suspect",
    "port-scan",
}
CRITICAL_TAGS = {"ics-write", "metasploit-port", "ioc-match"}


def map_tags_to_mitre(tags: list[str]) -> list[str]:
    out = []
    for t in tags:
        if t in MITRE_TAG_MAP and MITRE_TAG_MAP[t] not in out:
            out.append(MITRE_TAG_MAP[t])
    return out


def auto_triage_capture(db: DbSession, capture_id: int) -> list[dict]:
    """Evaluate CaseRule playbooks + default high-severity tags to auto-create/update Cases."""
    cap = db.query(Capture).filter(Capture.id == capture_id).first()
    if not cap:
        raise HTTPException(status_code=404, detail="Capture not found")

    sessions = db.query(Session).filter(Session.capture_id == capture_id).all()
    rules = db.query(CaseRule).filter(CaseRule.enabled.is_(True)).all()
    created_cases: list[dict] = []
    claimed_session_ids: set[int] = set()

    # 1. Evaluate custom CaseRule playbooks (supports comma-separated compound tags)
    for rule in rules:
        req_tags = {t.strip() for t in rule.match_tag.split(",") if t.strip()}
        if not req_tags:
            continue
        matched = [
            s
            for s in sessions
            if req_tags.issubset(set((s.metadata_json or {}).get("tags", [])))
        ]
        if not matched:
            continue
        first_s = matched[0]
        if rule.auto_legal_hold and not cap.legal_hold:
            cap.legal_hold = True
            db.commit()
        title = (
            rule.case_title_template.replace("{tag}", rule.match_tag)
            .replace("{dst_ip}", first_s.dst_ip or "-")
            .replace("{src_ip}", first_s.src_ip or "-")
            .replace("{capture}", cap.filename)
        )
        case_row = db.query(Case).filter(Case.title == title).first()
        if not case_row:
            case_row = Case(
                title=title,
                description=f"Auto-created by Playbook '{rule.name}' on capture {cap.filename}.",
                severity=rule.severity,
                status="open",
            )
            db.add(case_row)
            db.commit()
            db.refresh(case_row)

        existing_ids = {
            it.item_id
            for it in db.query(CaseItem)
            .filter(CaseItem.case_id == case_row.id, CaseItem.item_type == "session")
            .all()
        }
        added_cnt = 0
        for s in matched:
            claimed_session_ids.add(s.id)
            if s.id in existing_ids:
                continue
            mitre = ", ".join(map_tags_to_mitre((s.metadata_json or {}).get("tags", []))) or None
            db.add(
                CaseItem(
                    case_id=case_row.id,
                    item_type="session",
                    item_id=s.id,
                    note=f"Matched playbook rule '{rule.name}' ({rule.match_tag})",
                    mitre_technique=mitre,
                )
            )
            added_cnt += 1
        db.commit()
        if rule.notify_webhook and added_cnt > 0:
            import httpx
            for wh in db.query(WebhookConfig).filter(WebhookConfig.enabled.is_(True)).all():
                try:
                    httpx.post(wh.url, json={"event": "case_playbook", "case_id": case_row.id, "title": case_row.title, "rule": rule.name, "severity": rule.severity}, timeout=2.0)
                except Exception:
                    pass
        created_cases.append({"case_id": case_row.id, "title": case_row.title, "items_added": added_cnt, "rule": rule.name})

    # 2. Default auto-triage for remaining high-severity sessions
    unclaimed_alerts = []
    for s in sessions:
        if s.id in claimed_session_ids:
            continue
        tags = set((s.metadata_json or {}).get("tags", []))
        if tags & AUTO_TRIAGE_TAGS or any(t.startswith("rule:") for t in tags):
            unclaimed_alerts.append(s)

    if unclaimed_alerts:
        all_tags = set()
        for s in unclaimed_alerts:
            all_tags.update((s.metadata_json or {}).get("tags", []))
        sev = "critical" if (all_tags & CRITICAL_TAGS) else "high"
        title = f"Auto-Triage: {cap.filename} (#{cap.id})"
        case_row = db.query(Case).filter(Case.title == title).first()
        if not case_row:
            case_row = Case(
                title=title,
                description=f"Automated triage for {cap.filename}. Detected tags: {', '.join(sorted(all_tags & (AUTO_TRIAGE_TAGS | {t for t in all_tags if t.startswith('rule:')}) ))}.",
                severity=sev,
                status="open",
            )
            db.add(case_row)
            db.commit()
            db.refresh(case_row)

        existing_ids = {
            it.item_id
            for it in db.query(CaseItem)
            .filter(CaseItem.case_id == case_row.id, CaseItem.item_type == "session")
            .all()
        }
        added_cnt = 0
        for s in unclaimed_alerts:
            if s.id in existing_ids:
                continue
            tags = (s.metadata_json or {}).get("tags", [])
            mitre = ", ".join(map_tags_to_mitre(tags)) or None
            db.add(
                CaseItem(
                    case_id=case_row.id,
                    item_type="session",
                    item_id=s.id,
                    note=f"Auto-triaged tags: {', '.join(tags)}",
                    mitre_technique=mitre,
                )
            )
            added_cnt += 1
        db.commit()
        created_cases.append({"case_id": case_row.id, "title": case_row.title, "items_added": added_cnt, "rule": "default-auto-triage"})

    return created_cases


class CaseIn(BaseModel):
    title: str
    description: str = ""
    severity: str = "medium"
    status: str = "open"


class CaseItemIn(BaseModel):
    item_type: str  # packet, session
    item_id: int
    note: str = ""
    mitre_technique: Optional[str] = None


class CaseRuleIn(BaseModel):
    name: str
    match_tag: str
    severity: str = "high"
    case_title_template: str = "Playbook Alert: {tag} ({dst_ip})"
    auto_legal_hold: bool = False
    notify_webhook: bool = False
    enabled: bool = True


class PromoteHuntIn(BaseModel):
    title: str
    target: str = "sessions"  # packets, sessions
    query: str
    capture_id: Optional[int] = None
    severity: str = "medium"


@cases_router.get("/rules")
def list_case_rules(db: DbSession = Depends(get_db)):
    rows = db.query(CaseRule).order_by(CaseRule.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "match_tag": r.match_tag,
            "severity": r.severity,
            "case_title_template": r.case_title_template,
            "auto_legal_hold": r.auto_legal_hold,
            "notify_webhook": r.notify_webhook,
            "enabled": r.enabled,
        }
        for r in rows
    ]


@cases_router.post("/rules", status_code=201)
def create_case_rule(item: CaseRuleIn, db: DbSession = Depends(get_db)):
    row = CaseRule(
        name=item.name.strip(),
        match_tag=item.match_tag.strip(),
        severity=item.severity,
        case_title_template=item.case_title_template.strip(),
        auto_legal_hold=item.auto_legal_hold,
        notify_webhook=item.notify_webhook,
        enabled=item.enabled,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "name": row.name,
        "match_tag": row.match_tag,
        "severity": row.severity,
        "case_title_template": row.case_title_template,
        "auto_legal_hold": row.auto_legal_hold,
        "notify_webhook": row.notify_webhook,
        "enabled": row.enabled,
    }


@cases_router.delete("/rules/{rule_id}", status_code=204)
def delete_case_rule(rule_id: int, db: DbSession = Depends(get_db)):
    row = db.query(CaseRule).filter(CaseRule.id == rule_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Case rule not found")
    db.delete(row)
    db.commit()
    return None


@cases_router.post("/auto-triage/{capture_id}")
def trigger_auto_triage(capture_id: int, db: DbSession = Depends(get_db)):
    cases_created = auto_triage_capture(db, capture_id)
    return {"capture_id": capture_id, "cases_created": cases_created}


@cases_router.post("/promote-hunt", status_code=201)
def promote_hunt_to_case(req: PromoteHuntIn, db: DbSession = Depends(get_db)):
    from backend.api.sessions import apply_session_search

    case_row = Case(
        title=req.title.strip(),
        description=f"Promoted from {req.target} hunt: `{req.query}`",
        severity=req.severity,
        status="open",
    )
    db.add(case_row)
    db.commit()
    db.refresh(case_row)

    added = 0
    if req.target == "packets":
        q = db.query(Packet)
        if req.capture_id is not None:
            q = q.filter(Packet.capture_id == req.capture_id)
        if req.query.strip():
            try:
                q = q.filter(parse_display_filter(req.query.strip()))
            except FilterSyntaxError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        for p in q.order_by(Packet.capture_index.asc()).limit(100).all():
            db.add(CaseItem(case_id=case_row.id, item_type="packet", item_id=p.id, note=f"Hunt: {req.query}"))
            added += 1
    else:
        q = db.query(Session)
        if req.capture_id is not None:
            q = q.filter(Session.capture_id == req.capture_id)
        q = apply_session_search(q, req.query)
        for s in q.order_by(Session.first_seen.asc()).limit(100).all():
            mitre = ", ".join(map_tags_to_mitre((s.metadata_json or {}).get("tags", []))) or None
            db.add(CaseItem(case_id=case_row.id, item_type="session", item_id=s.id, note=f"Hunt: {req.query}", mitre_technique=mitre))
            added += 1
    db.commit()
    return {"case_id": case_row.id, "title": case_row.title, "items_added": added}


@cases_router.get("")
def list_cases(db: DbSession = Depends(get_db)):
    rows = db.query(Case).order_by(Case.created_at.desc()).all()
    return [
        {
            "id": c.id,
            "title": c.title,
            "description": c.description,
            "severity": c.severity,
            "status": c.status,
            "item_count": len(c.items),
            "created_at": c.created_at.isoformat(),
        }
        for c in rows
    ]


@cases_router.post("", status_code=201)
def create_case(item: CaseIn, db: DbSession = Depends(get_db)):
    row = Case(
        title=item.title.strip(),
        description=item.description.strip(),
        severity=item.severity,
        status=item.status,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "title": row.title,
        "description": row.description,
        "severity": row.severity,
        "status": row.status,
        "item_count": 0,
        "created_at": row.created_at.isoformat(),
    }


@cases_router.get("/{case_id}")
def get_case_detail(case_id: int, db: DbSession = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    items_out = []
    for it in c.items:
        summary = ""
        mitre = it.mitre_technique
        if it.item_type == "session":
            s = db.query(Session).filter(Session.id == it.item_id).first()
            if s:
                summary = f"{s.src_ip}:{s.src_port} -> {s.dst_ip}:{s.dst_port} ({s.service or s.protocol}, {s.packet_count} pkts)"
                if not mitre:
                    mapped = map_tags_to_mitre((s.metadata_json or {}).get("tags", []))
                    mitre = ", ".join(mapped) if mapped else None
        elif it.item_type == "packet":
            p = db.query(Packet).filter(Packet.id == it.item_id).first()
            if p:
                summary = f"Frame #{p.capture_index} {p.src_ip} -> {p.dst_ip} ({p.protocol}): {p.info or ''}"
        items_out.append(
            {
                "id": it.id,
                "item_type": it.item_type,
                "item_id": it.item_id,
                "summary": summary,
                "note": it.note,
                "mitre_technique": mitre,
                "created_at": it.created_at.isoformat(),
            }
        )
    return {
        "id": c.id,
        "title": c.title,
        "description": c.description,
        "severity": c.severity,
        "status": c.status,
        "created_at": c.created_at.isoformat(),
        "items": items_out,
    }


@cases_router.post("/{case_id}/items", status_code=201)
def add_case_item(case_id: int, item: CaseItemIn, db: DbSession = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    if item.item_type not in ("packet", "session"):
        raise HTTPException(status_code=400, detail="item_type must be packet or session")
    mitre = item.mitre_technique
    if item.item_type == "session" and not mitre:
        s = db.query(Session).filter(Session.id == item.item_id).first()
        if s:
            mapped = map_tags_to_mitre((s.metadata_json or {}).get("tags", []))
            mitre = ", ".join(mapped) if mapped else None
    row = CaseItem(
        case_id=case_id,
        item_type=item.item_type,
        item_id=item.item_id,
        note=item.note,
        mitre_technique=mitre,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "case_id": case_id, "item_type": row.item_type, "item_id": row.item_id, "mitre_technique": row.mitre_technique}


@cases_router.delete("/{case_id}", status_code=204)
def delete_case(case_id: int, db: DbSession = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    db.delete(c)
    db.commit()
    return None


@cases_router.get("/{case_id}/timeline")
def get_case_timeline(case_id: int, db: DbSession = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    events: list[dict] = []
    for it in c.items:
        if it.item_type == "session":
            s = db.query(Session).filter(Session.id == it.item_id).first()
            if s:
                events.append(
                    {
                        "timestamp": s.first_seen.isoformat(),
                        "type": "session",
                        "id": s.id,
                        "src": f"{s.src_ip}:{s.src_port}" if s.src_port else (s.src_ip or "-"),
                        "dst": f"{s.dst_ip}:{s.dst_port}" if s.dst_port else (s.dst_ip or "-"),
                        "service": s.service or s.protocol,
                        "tags": (s.metadata_json or {}).get("tags", []),
                        "mitre": it.mitre_technique,
                        "note": it.note,
                    }
                )
        elif it.item_type == "packet":
            p = db.query(Packet).filter(Packet.id == it.item_id).first()
            if p:
                events.append(
                    {
                        "timestamp": p.timestamp.isoformat(),
                        "type": "packet",
                        "id": p.id,
                        "src": f"{p.src_ip}:{p.src_port}" if p.src_port else (p.src_ip or "-"),
                        "dst": f"{p.dst_ip}:{p.dst_port}" if p.dst_port else (p.dst_ip or "-"),
                        "service": p.protocol,
                        "tags": [],
                        "mitre": it.mitre_technique,
                        "note": p.info or it.note,
                    }
                )
    events.sort(key=lambda e: e["timestamp"])
    return {"case_id": case_id, "count": len(events), "events": events}


@cases_router.get("/{case_id}/report")
def export_case_report(case_id: int, db: DbSession = Depends(get_db)):
    from backend.api.map import export_network_map
    from backend.api.sessions import _carve_http_artifacts

    detail = get_case_detail(case_id, db)
    lines = [
        f"# PacketScope Incident Report: {detail['title']}",
        "",
        f"- **Case ID**: {detail['id']}",
        f"- **Severity**: {detail['severity'].upper()}",
        f"- **Status**: {detail['status']}",
        f"- **Created**: {detail['created_at']}",
        "",
        "## Description",
        detail["description"] or "_No description provided._",
        "",
        f"## Evidence Items ({len(detail['items'])})",
    ]

    capture_ids: set[int] = set()
    carved_artifacts: list[dict] = []

    for idx, it in enumerate(detail["items"], 1):
        lines.append(f"### {idx}. {it['item_type'].upper()} #{it['item_id']}")
        if it["summary"]:
            lines.append(f"- **Summary**: `{it['summary']}`")
        if it["mitre_technique"]:
            lines.append(f"- **MITRE ATT&CK**: {it['mitre_technique']}")
        if it["note"]:
            lines.append(f"- **Analyst Note**: {it['note']}")
        lines.append("")

        if it["item_type"] == "session":
            s = db.query(Session).filter(Session.id == it["item_id"]).first()
            if s:
                capture_ids.add(s.capture_id)
                try:
                    for art in _carve_http_artifacts(db, s.id):
                        carved_artifacts.append({"session_id": s.id, **art})
                except Exception:
                    pass
        elif it["item_type"] == "packet":
            p = db.query(Packet).filter(Packet.id == it["item_id"]).first()
            if p:
                capture_ids.add(p.capture_id)

    if carved_artifacts:
        lines.append(f"## Carved Artifacts ({len(carved_artifacts)})")
        for a in carved_artifacts:
            lines.append(
                f"- **Session #{a['session_id']}** `{a['filename']}` ({a['content_type']}, {a['size']} B) — SHA-256: `{a['sha256']}` | MD5: `{a['md5']}`"
            )
        lines.append("")

    if capture_ids:
        lines.append("## Chain of Custody (Capture Integrity)")
        for cap_row in db.query(Capture).filter(Capture.id.in_(sorted(capture_ids))).all():
            lines.append(f"- **Capture #{cap_row.id} (`{cap_row.filename}`)**: SHA-256 `{cap_row.file_sha256 or 'N/A'}` ({cap_row.file_size} bytes)")
        lines.append("")

        tl = get_case_timeline(case_id, db)
        if tl["events"]:
            lines.append(f"## Forensic Timeline ({tl['count']} events)")
            for ev in tl["events"]:
                lines.append(f"- `{ev['timestamp']}` | **{ev['type'].upper()} #{ev['id']}** | `{ev['src']}` -> `{ev['dst']}` ({ev['service']}) {ev['note']}")
            lines.append("")

        cid = sorted(capture_ids)[0]
        mmd_resp = export_network_map(format="mermaid", capture_id=cid, db=db)
        mmd_text = mmd_resp.body.decode("utf-8", errors="replace")
        lines.extend(["## Network Topology", "```mermaid", mmd_text, "```", ""])

    md = "\n".join(lines)
    return Response(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="case_{case_id}_report.md"'},
    )


class HuntIn(BaseModel):
    name: str
    target: str = "packets"  # packets, sessions
    query: str
    description: str = ""


@hunts_router.get("")
def list_hunts(target: Optional[str] = None, db: DbSession = Depends(get_db)):
    q = db.query(SavedHunt)
    if target:
        q = q.filter(SavedHunt.target == target)
    rows = q.order_by(SavedHunt.created_at.desc()).all()
    return [{"id": r.id, "name": r.name, "target": r.target, "query": r.query, "description": r.description} for r in rows]


@hunts_router.post("", status_code=201)
def create_hunt(item: HuntIn, db: DbSession = Depends(get_db)):
    if item.target not in ("packets", "sessions"):
        raise HTTPException(status_code=400, detail="target must be packets or sessions")
    existing = db.query(SavedHunt).filter(SavedHunt.name == item.name.strip()).first()
    if existing:
        existing.query = item.query
        existing.target = item.target
        existing.description = item.description
        db.commit()
        db.refresh(existing)
        row = existing
    else:
        row = SavedHunt(name=item.name.strip(), target=item.target, query=item.query, description=item.description)
        db.add(row)
        db.commit()
        db.refresh(row)
    return {"id": row.id, "name": row.name, "target": row.target, "query": row.query, "description": row.description}


@hunts_router.delete("/{hunt_id}", status_code=204)
def delete_hunt(hunt_id: int, db: DbSession = Depends(get_db)):
    row = db.query(SavedHunt).filter(SavedHunt.id == hunt_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Saved hunt not found")
    db.delete(row)
    db.commit()
    return None
