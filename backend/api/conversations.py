from datetime import datetime
from typing import Any, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.models import Session

router = APIRouter(prefix="/api/conversations", tags=["conversations"])


@router.get("")
def list_conversations(
    capture_id: Optional[int] = None,
    q: Optional[str] = Query(default=None, description="Filter by IP address, protocol, or service"),
    sort_by: str = Query(default="byte_count", pattern="^(byte_count|packet_count|session_count|duration)$"),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: DbSession = Depends(get_db),
):
    query = db.query(Session).filter(Session.src_ip.isnot(None), Session.dst_ip.isnot(None))
    if capture_id is not None:
        query = query.filter(Session.capture_id == capture_id)

    sessions = query.all()
    conv_map: dict[tuple[str, str], dict[str, Any]] = {}

    for s in sessions:
        src = s.src_ip or ""
        dst = s.dst_ip or ""
        if src <= dst:
            ip_a, ip_b = src, dst
            a_to_b_pkts, b_to_a_pkts = s.client_packets, s.server_packets
            a_to_b_bytes, b_to_a_bytes = s.client_bytes, s.server_bytes
        else:
            ip_a, ip_b = dst, src
            a_to_b_pkts, b_to_a_pkts = s.server_packets, s.client_packets
            a_to_b_bytes, b_to_a_bytes = s.server_bytes, s.client_bytes

        key = (ip_a, ip_b)
        entry = conv_map.get(key)
        if entry is None:
            entry = {
                "ip_a": ip_a,
                "ip_b": ip_b,
                "session_count": 0,
                "packet_count": 0,
                "byte_count": 0,
                "a_to_b_packets": 0,
                "b_to_a_packets": 0,
                "a_to_b_bytes": 0,
                "b_to_a_bytes": 0,
                "protocols": set(),
                "first_seen": s.first_seen,
                "last_seen": s.last_seen,
            }
            conv_map[key] = entry

        entry["session_count"] += 1
        entry["packet_count"] += s.packet_count
        entry["byte_count"] += s.byte_count
        entry["a_to_b_packets"] += a_to_b_pkts
        entry["b_to_a_packets"] += b_to_a_pkts
        entry["a_to_b_bytes"] += a_to_b_bytes
        entry["b_to_a_bytes"] += b_to_a_bytes
        if s.protocol:
            entry["protocols"].add(s.protocol)
        if s.service:
            entry["protocols"].add(s.service)
        if s.first_seen < entry["first_seen"]:
            entry["first_seen"] = s.first_seen
        if s.last_seen > entry["last_seen"]:
            entry["last_seen"] = s.last_seen

    items = []
    q_terms = q.strip().lower().split() if q and q.strip() else []
    for entry in conv_map.values():
        protos = sorted(entry["protocols"])
        if q_terms:
            haystack = f"{entry['ip_a']} {entry['ip_b']} {' '.join(protos)}".lower()
            skip = False
            for t in q_terms:
                if t.startswith("!") and len(t) > 1:
                    if t[1:] in haystack:
                        skip = True
                        break
                elif t not in haystack:
                    skip = True
                    break
            if skip:
                continue
        dur = max(0.0, (entry["last_seen"] - entry["first_seen"]).total_seconds())
        items.append(
            {
                "ip_a": entry["ip_a"],
                "ip_b": entry["ip_b"],
                "session_count": entry["session_count"],
                "packet_count": entry["packet_count"],
                "byte_count": entry["byte_count"],
                "a_to_b_packets": entry["a_to_b_packets"],
                "b_to_a_packets": entry["b_to_a_packets"],
                "a_to_b_bytes": entry["a_to_b_bytes"],
                "b_to_a_bytes": entry["b_to_a_bytes"],
                "protocols": protos,
                "first_seen": entry["first_seen"].isoformat(),
                "last_seen": entry["last_seen"].isoformat(),
                "duration": round(dur, 6),
            }
        )

    items.sort(key=lambda x: x[sort_by], reverse=True)
    total = len(items)
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items[offset : offset + limit],
    }
