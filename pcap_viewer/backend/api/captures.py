from collections import Counter
from pathlib import Path
import shutil
import uuid
from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import func
from sqlalchemy.orm import Session as DbSession

from backend.config import CAPTURES_DIR
from backend.database import SessionLocal, get_db
from backend.ingest.reader import detect_format
from backend.ingest.sessions import ingest_capture
from backend.models import Capture, Packet, Session
from backend.schemas import CaptureOut

router = APIRouter(prefix="/api/captures", tags=["captures"])


def _run_ingest_bg(capture_id: int) -> None:
    db = SessionLocal()
    try:
        ingest_capture(db, capture_id)
    finally:
        db.close()


@router.post("", response_model=CaptureOut, status_code=201)
async def upload_capture(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    auto_ingest: bool = Query(default=True),
    background: bool = Query(default=False),
    db: DbSession = Depends(get_db),
):
    filename = Path(file.filename or "capture.pcap").name
    unique_name = f"{uuid.uuid4().hex}_{filename}"
    dest_path = CAPTURES_DIR / unique_name

    with open(dest_path, "wb") as out:
        shutil.copyfileobj(file.file, out)

    file_size = dest_path.stat().st_size
    try:
        fmt = detect_format(str(dest_path))
    except ValueError as exc:
        dest_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    capture = Capture(
        filename=filename,
        file_path=str(dest_path),
        file_size=file_size,
        file_format=fmt,
        status="pending",
    )
    db.add(capture)
    db.commit()
    db.refresh(capture)

    if auto_ingest:
        if background:
            capture.status = "ingesting"
            db.commit()
            db.refresh(capture)
            background_tasks.add_task(_run_ingest_bg, capture.id)
        else:
            capture = ingest_capture(db, capture.id)

    return capture


@router.get("", response_model=list[CaptureOut])
def list_captures(db: DbSession = Depends(get_db)):
    return db.query(Capture).order_by(Capture.created_at.desc(), Capture.id.desc()).all()


@router.get("/{capture_id}", response_model=CaptureOut)
def get_capture(capture_id: int, db: DbSession = Depends(get_db)):
    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")
    return capture


@router.post("/{capture_id}/ingest", response_model=CaptureOut)
def trigger_ingest(
    capture_id: int,
    background_tasks: BackgroundTasks,
    background: bool = Query(default=False),
    db: DbSession = Depends(get_db),
):
    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")
    if background:
        capture.status = "ingesting"
        capture.processed_packets = 0
        capture.progress_pct = 0.0
        db.commit()
        db.refresh(capture)
        background_tasks.add_task(_run_ingest_bg, capture_id)
        return capture
    return ingest_capture(db, capture_id)


@router.delete("/{capture_id}", status_code=204)
def delete_capture(capture_id: int, db: DbSession = Depends(get_db)):
    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")
    file_path = Path(capture.file_path)
    db.delete(capture)
    db.commit()
    file_path.unlink(missing_ok=True)
    return None


@router.get("/{capture_id}/stats")
def capture_stats(capture_id: int, db: DbSession = Depends(get_db)):
    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")

    agg_row = (
        db.query(
            func.count(Packet.id),
            func.coalesce(func.sum(Packet.packet_length), 0),
            func.min(Packet.timestamp),
            func.max(Packet.timestamp),
        )
        .filter(Packet.capture_id == capture_id)
        .one()
    )
    pkt_count, total_bytes, min_ts_dt, max_ts_dt = agg_row

    proto_rows = (
        db.query(
            Packet.protocol,
            func.count(Packet.id),
            func.coalesce(func.sum(Packet.packet_length), 0),
        )
        .filter(Packet.capture_id == capture_id)
        .group_by(Packet.protocol)
        .order_by(func.count(Packet.id).desc())
        .all()
    )

    src_rows = (
        db.query(Packet.src_ip, func.count(Packet.id), func.coalesce(func.sum(Packet.packet_length), 0))
        .filter(Packet.capture_id == capture_id, Packet.src_ip.isnot(None))
        .group_by(Packet.src_ip)
        .all()
    )
    dst_rows = (
        db.query(Packet.dst_ip, func.count(Packet.id), func.coalesce(func.sum(Packet.packet_length), 0))
        .filter(Packet.capture_id == capture_id, Packet.dst_ip.isnot(None))
        .group_by(Packet.dst_ip)
        .all()
    )
    ep_packets: Counter[str] = Counter()
    ep_bytes: Counter[str] = Counter()
    for ip, cnt, b in src_rows:
        ep_packets[ip] += cnt
        ep_bytes[ip] += b
    for ip, cnt, b in dst_rows:
        ep_packets[ip] += cnt
        ep_bytes[ip] += b

    svc_rows = (
        db.query(Session.service, func.count(Session.id))
        .filter(Session.capture_id == capture_id)
        .group_by(Session.service)
        .order_by(func.count(Session.id).desc())
        .all()
    )
    session_count = sum(c for _, c in svc_rows)

    timeline = []
    if pkt_count and min_ts_dt and max_ts_dt:
        min_ts = min_ts_dt.timestamp()
        max_ts = max_ts_dt.timestamp()
        span = max(max_ts - min_ts, 1.0)
        num_buckets = min(40, max(1, pkt_count))
        bucket_width = span / num_buckets

        bucket_expr = func.cast(
            (func.julianday(Packet.timestamp) - func.julianday(min_ts_dt)) * 86400.0 / bucket_width,
            Packet.id.type,
        )
        bucket_rows = (
            db.query(
                bucket_expr,
                func.count(Packet.id),
                func.coalesce(func.sum(Packet.packet_length), 0),
            )
            .filter(Packet.capture_id == capture_id)
            .group_by(bucket_expr)
            .all()
        )
        buckets = [
            {"index": i, "packets": 0, "bytes": 0, "start": min_ts + i * bucket_width, "end": min_ts + (i + 1) * bucket_width}
            for i in range(num_buckets)
        ]
        for b_idx, cnt, b_sum in bucket_rows:
            idx = max(0, min(num_buckets - 1, int(b_idx or 0)))
            buckets[idx]["packets"] += cnt
            buckets[idx]["bytes"] += b_sum
        timeline = buckets

    return {
        "capture_id": capture_id,
        "packet_count": pkt_count,
        "session_count": session_count,
        "total_bytes": int(total_bytes or 0),
        "protocols": [
            {"protocol": p, "packets": c, "bytes": int(b)}
            for p, c, b in proto_rows
        ],
        "services": [
            {"service": s or "UNKNOWN", "sessions": c}
            for s, c in svc_rows
        ],
        "top_endpoints": [
            {"ip": ip, "packets": c, "bytes": int(ep_bytes[ip])}
            for ip, c in ep_packets.most_common(15)
        ],
        "timeline": timeline,
    }
