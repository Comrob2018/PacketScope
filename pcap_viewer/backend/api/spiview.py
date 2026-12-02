from collections import Counter
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, cast, or_
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.models import Session

router = APIRouter(prefix="/api/spiview", tags=["spiview"])


@router.get("")
def get_spiview(
    capture_id: Optional[int] = None,
    q: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=15, ge=1, le=100),
    db: DbSession = Depends(get_db),
):
    query = db.query(Session)
    if capture_id is not None:
        query = query.filter(Session.capture_id == capture_id)
    if start_time:
        query = query.filter(Session.last_seen >= start_time)
    if end_time:
        query = query.filter(Session.first_seen <= end_time)
    if q and q.strip():
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Session.src_ip.ilike(term),
                Session.dst_ip.ilike(term),
                Session.service.ilike(term),
                Session.protocol.ilike(term),
                Session.flow_id.ilike(term),
                cast(Session.metadata_json, String).ilike(term),
            )
        )

    sessions = query.all()
    fields: dict[str, Counter[str]] = {
        "service": Counter(),
        "protocol": Counter(),
        "tags": Counter(),
        "src_ip": Counter(),
        "dst_ip": Counter(),
        "dst_port": Counter(),
        "http_hosts": Counter(),
        "http_uris": Counter(),
        "http_user_agents": Counter(),
        "tls_snis": Counter(),
        "tls_ja3": Counter(),
        "tls_ja3s": Counter(),
        "dns_queries": Counter(),
    }

    for s in sessions:
        if s.service:
            fields["service"][s.service] += 1
        if s.protocol:
            fields["protocol"][s.protocol] += 1
        if s.src_ip:
            fields["src_ip"][s.src_ip] += 1
        if s.dst_ip:
            fields["dst_ip"][s.dst_ip] += 1
        if s.dst_port is not None:
            fields["dst_port"][str(s.dst_port)] += 1

        meta = s.metadata_json or {}
        for key in ("tags", "http_hosts", "http_uris", "http_user_agents", "tls_snis", "tls_ja3", "tls_ja3s", "dns_queries"):
            for val in meta.get(key, []):
                fields[key][str(val)] += 1

    return {
        "session_count": len(sessions),
        "fields": {
            fname: [{"value": val, "count": cnt} for val, cnt in counter.most_common(limit)]
            for fname, counter in fields.items()
            if counter
        },
    }
