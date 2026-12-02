from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, cast, func, or_
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.models import Packet, Session

router = APIRouter(prefix="/api/timeline", tags=["timeline"])


@router.get("")
def get_timeline(
    capture_id: Optional[int] = None,
    q: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    metric: str = Query(default="sessions", pattern="^(sessions|packets|bytes)$"),
    bounding: str = Query(default="last", pattern="^(first|last)$"),
    buckets: int = Query(default=80, ge=10, le=240),
    db: DbSession = Depends(get_db),
):
    if metric == "sessions":
        ts_col = Session.last_seen if bounding == "last" else Session.first_seen
        query = db.query(Session)
        if capture_id is not None:
            query = query.filter(Session.capture_id == capture_id)
        if start_time:
            query = query.filter(ts_col >= start_time)
        if end_time:
            query = query.filter(ts_col <= end_time)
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
        min_dt, max_dt, total_count = query.with_entities(
            func.min(ts_col),
            func.max(ts_col),
            func.count(Session.id),
        ).one()
    else:
        ts_col = Packet.timestamp
        query = db.query(Packet)
        if capture_id is not None:
            query = query.filter(Packet.capture_id == capture_id)
        if start_time:
            query = query.filter(Packet.timestamp >= start_time)
        if end_time:
            query = query.filter(Packet.timestamp <= end_time)
        if q and q.strip():
            term = f"%{q.strip()}%"
            query = query.filter(
                or_(
                    Packet.src_ip.ilike(term),
                    Packet.dst_ip.ilike(term),
                    Packet.protocol.ilike(term),
                    Packet.info.ilike(term),
                    cast(Packet.metadata_json, String).ilike(term),
                )
            )
        val_expr = func.count(Packet.id) if metric == "packets" else func.coalesce(func.sum(Packet.packet_length), 0)
        min_dt, max_dt, total_count = query.with_entities(
            func.min(Packet.timestamp),
            func.max(Packet.timestamp),
            val_expr,
        ).one()

    if not min_dt or not max_dt or not total_count:
        return {
            "start_time": start_time.isoformat() if start_time else None,
            "end_time": end_time.isoformat() if end_time else None,
            "duration_sec": 0.0,
            "interval_sec": 0.0,
            "metric": metric,
            "total": 0,
            "buckets": [],
        }

    eff_start = start_time or min_dt
    eff_end = end_time or max_dt
    start_epoch = eff_start.timestamp()
    end_epoch = eff_end.timestamp()
    span = max(end_epoch - start_epoch, 1.0)
    if end_epoch <= start_epoch:
        end_epoch = start_epoch + span

    bucket_width = span / buckets
    bucket_idx_expr = func.cast(
        (func.julianday(ts_col) - func.julianday(eff_start)) * 86400.0 / bucket_width,
        Packet.id.type,
    )

    if metric == "sessions":
        rows = query.with_entities(bucket_idx_expr, func.count(Session.id)).group_by(bucket_idx_expr).all()
    elif metric == "packets":
        rows = query.with_entities(bucket_idx_expr, func.count(Packet.id)).group_by(bucket_idx_expr).all()
    else:
        rows = query.with_entities(bucket_idx_expr, func.coalesce(func.sum(Packet.packet_length), 0)).group_by(bucket_idx_expr).all()

    out_buckets = [
        {
            "index": i,
            "start": start_epoch + i * bucket_width,
            "end": start_epoch + (i + 1) * bucket_width,
            "value": 0,
        }
        for i in range(buckets)
    ]
    for b_idx, val in rows:
        idx = max(0, min(buckets - 1, int(b_idx or 0)))
        out_buckets[idx]["value"] += int(val or 0)

    return {
        "start_time": datetime.fromtimestamp(start_epoch, tz=timezone.utc).isoformat(),
        "end_time": datetime.fromtimestamp(end_epoch, tz=timezone.utc).isoformat(),
        "duration_sec": round(span, 3),
        "interval_sec": round(bucket_width, 3),
        "metric": metric,
        "total": int(total_count or 0),
        "buckets": out_buckets,
    }
