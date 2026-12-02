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


@router.get("/graph")
def get_spigraph(
    capture_id: Optional[int] = None,
    q: Optional[str] = None,
    field: str = Query(default="service", pattern="^(service|protocol|dst_port|tags|src_ip|dst_ip)$"),
    buckets: int = Query(default=30, ge=5, le=100),
    top_n: int = Query(default=6, ge=1, le=12),
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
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
    if not sessions:
        return {"field": field, "buckets": [], "series": []}

    min_ts = min(s.first_seen.timestamp() for s in sessions)
    max_ts = max(s.first_seen.timestamp() for s in sessions)
    span = max(max_ts - min_ts, 1.0)
    bucket_w = span / buckets

    def extract_vals(s: Session) -> list[str]:
        if field == "service":
            return [s.service or "UNKNOWN"]
        if field == "protocol":
            return [s.protocol or "UNKNOWN"]
        if field == "dst_port":
            return [str(s.dst_port)] if s.dst_port is not None else ["none"]
        if field == "src_ip":
            return [s.src_ip or "unknown"]
        if field == "dst_ip":
            return [s.dst_ip or "unknown"]
        if field == "tags":
            return (s.metadata_json or {}).get("tags", []) or ["untagged"]
        return ["unknown"]

    totals: Counter[str] = Counter()
    for s in sessions:
        for v in extract_vals(s):
            totals[v] += 1

    top_keys = [k for k, _ in totals.most_common(top_n)]
    series_map: dict[str, list[int]] = {k: [0] * buckets for k in top_keys}

    for s in sessions:
        b_idx = int((s.first_seen.timestamp() - min_ts) / bucket_w)
        b_idx = max(0, min(buckets - 1, b_idx))
        for v in extract_vals(s):
            if v in series_map:
                series_map[v][b_idx] += 1

    return {
        "field": field,
        "start": min_ts,
        "end": min_ts + span,
        "buckets": [min_ts + i * bucket_w for i in range(buckets)],
        "series": [{"name": k, "counts": series_map[k], "total": totals[k]} for k in top_keys],
    }
