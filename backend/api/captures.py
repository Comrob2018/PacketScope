from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from pathlib import Path
import shutil
import uuid
from fastapi import APIRouter, BackgroundTasks, Depends, File, Header, HTTPException, Query, UploadFile
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session as DbSession

from backend import config as app_config
from backend.api.auth import log_audit
from backend.config import CAPTURES_DIR, DATA_DIR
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
    sensor_name: str | None = Query(default=None),
    x_sensor_key: str | None = Header(default=None),
    db: DbSession = Depends(get_db),
):
    if app_config.SENSOR_API_KEY and sensor_name:
        if not x_sensor_key or not hmac.compare_digest(x_sensor_key, app_config.SENSOR_API_KEY):
            raise HTTPException(status_code=401, detail="Invalid or missing X-Sensor-Key")
    filename = Path(file.filename or "capture.pcap").name
    unique_name = f"{uuid.uuid4().hex}_{filename}"
    dest_path = CAPTURES_DIR / unique_name

    with open(dest_path, "wb") as out:
        shutil.copyfileobj(file.file, out)

    file_size = dest_path.stat().st_size
    h = hashlib.sha256()
    with open(dest_path, "rb") as rf:
        while chunk := rf.read(65536):
            h.update(chunk)
    file_sha256 = h.hexdigest()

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
        file_sha256=file_sha256,
        sensor_name=sensor_name,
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

    log_audit(db, sensor_name or "local-admin", "upload_capture", f"capture:{capture.id}", capture.filename)
    return capture


@router.get("", response_model=list[CaptureOut])
def list_captures(db: DbSession = Depends(get_db)):
    return db.query(Capture).order_by(Capture.created_at.desc(), Capture.id.desc()).all()


@router.get("/diff")
def diff_captures(
    baseline_id: int = Query(...),
    target_id: int = Query(...),
    db: DbSession = Depends(get_db),
):
    from backend.ingest.decoder import classify_ip

    base_cap = db.query(Capture).filter(Capture.id == baseline_id).first()
    targ_cap = db.query(Capture).filter(Capture.id == target_id).first()
    if not base_cap or not targ_cap:
        raise HTTPException(status_code=404, detail="Baseline or target capture not found")

    def _collect(cid: int):
        sessions = db.query(Session).filter(Session.capture_id == cid).all()
        ips, ext_ips, ports, services, ja3s, domains, convs = set(), set(), set(), set(), set(), set(), set()
        for s in sessions:
            for ip in (s.src_ip, s.dst_ip):
                if ip:
                    ips.add(ip)
                    if classify_ip(ip) == "external":
                        ext_ips.add(ip)
            if s.dst_port is not None:
                ports.add(s.dst_port)
            if s.service:
                services.add(s.service)
            if s.src_ip and s.dst_ip:
                pair = tuple(sorted([s.src_ip, s.dst_ip]))
                convs.add(f"{pair[0]} <-> {pair[1]}")
            meta = s.metadata_json or {}
            ja3s.update(meta.get("tls_ja3", []))
            domains.update(meta.get("dns_queries", []))
            domains.update(meta.get("http_hosts", []))
            domains.update(meta.get("tls_snis", []))
        return ips, ext_ips, ports, services, ja3s, domains, convs

    b_ips, b_ext, b_ports, b_svcs, b_ja3, b_dom, b_convs = _collect(baseline_id)
    t_ips, t_ext, t_ports, t_svcs, t_ja3, t_dom, t_convs = _collect(target_id)

    return {
        "baseline": {"id": base_cap.id, "filename": base_cap.filename},
        "target": {"id": targ_cap.id, "filename": targ_cap.filename},
        "new_ips": sorted(t_ips - b_ips),
        "new_external_ips": sorted(t_ext - b_ext),
        "new_dst_ports": sorted(t_ports - b_ports),
        "new_services": sorted(t_svcs - b_svcs),
        "new_ja3": sorted(t_ja3 - b_ja3),
        "new_domains": sorted(t_dom - b_dom),
        "new_conversations": sorted(t_convs - b_convs),
    }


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
    if capture.legal_hold:
        raise HTTPException(status_code=409, detail="Capture is under Legal Hold and cannot be deleted")
    file_path = Path(capture.file_path)
    keylog_path = Path(capture.keylog_path) if capture.keylog_path else None
    db.delete(capture)
    db.commit()
    file_path.unlink(missing_ok=True)
    if keylog_path:
        keylog_path.unlink(missing_ok=True)
    log_audit(db, "local-admin", "delete_capture", f"capture:{capture_id}")
    return None


@router.post("/{capture_id}/legal-hold", response_model=CaptureOut)
def set_legal_hold(capture_id: int, hold: bool = Query(default=True), db: DbSession = Depends(get_db)):
    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")
    capture.legal_hold = hold
    db.commit()
    db.refresh(capture)
    return capture


@router.post("/{capture_id}/keylog", response_model=CaptureOut)
async def upload_keylog(capture_id: int, file: UploadFile = File(...), db: DbSession = Depends(get_db)):
    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")
    keylog_dir = DATA_DIR / "keylogs"
    keylog_dir.mkdir(parents=True, exist_ok=True)
    dest = keylog_dir / f"cap_{capture_id}_{uuid.uuid4().hex[:8]}.log"
    with open(dest, "wb") as out:
        shutil.copyfileobj(file.file, out)
    capture.keylog_path = str(dest)
    db.commit()
    db.refresh(capture)
    return capture


class RetentionIn(BaseModel):
    max_age_days: int = 30
    max_total_mb: int = 0


@router.post("/retention")
def run_retention(req: RetentionIn, db: DbSession = Depends(get_db)):
    deleted_ids = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=req.max_age_days) if req.max_age_days > 0 else None
    if cutoff:
        old_caps = db.query(Capture).filter(Capture.legal_hold.is_(False), Capture.created_at < cutoff).all()
        for c in old_caps:
            fp = Path(c.file_path)
            deleted_ids.append(c.id)
            db.delete(c)
            fp.unlink(missing_ok=True)
        db.commit()

    if req.max_total_mb > 0:
        limit_bytes = req.max_total_mb * 1024 * 1024
        caps = db.query(Capture).order_by(Capture.created_at.desc()).all()
        total = sum(c.file_size for c in caps)
        for c in reversed(caps):
            if total <= limit_bytes:
                break
            if c.legal_hold:
                continue
            fp = Path(c.file_path)
            total -= c.file_size
            deleted_ids.append(c.id)
            db.delete(c)
            fp.unlink(missing_ok=True)
        db.commit()

    return {"deleted_count": len(deleted_ids), "deleted_ids": deleted_ids}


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


@router.get("/{capture_id}/artifacts")
def list_capture_artifacts(capture_id: int, db: DbSession = Depends(get_db)):
    from backend.api.sessions import _carve_http_artifacts

    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")

    http_sessions = (
        db.query(Session)
        .filter(Session.capture_id == capture_id, Session.service == "HTTP")
        .order_by(Session.first_seen.asc())
        .all()
    )
    items = []
    for s in http_sessions:
        try:
            for art in _carve_http_artifacts(db, s.id):
                items.append(
                    {
                        "session_id": s.id,
                        "flow_id": s.flow_id,
                        "src_ip": s.src_ip,
                        "dst_ip": s.dst_ip,
                        **{k: v for k, v in art.items() if k != "raw_bytes"},
                    }
                )
        except Exception:
            continue

    return {"capture_id": capture_id, "count": len(items), "items": items}


@router.get("/{capture_id}/verify")
def verify_capture_integrity(capture_id: int, db: DbSession = Depends(get_db)):
    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")
    fp = Path(capture.file_path)
    if not fp.exists():
        raise HTTPException(status_code=404, detail="Capture file missing from disk")
    h = hashlib.sha256()
    with open(fp, "rb") as rf:
        while chunk := rf.read(65536):
            h.update(chunk)
    current = h.hexdigest()
    stored = capture.file_sha256
    verified = bool(stored and hmac.compare_digest(stored, current))
    log_audit(db, "local-admin", "verify_integrity", f"capture:{capture_id}", f"verified={verified}")
    return {
        "capture_id": capture_id,
        "filename": capture.filename,
        "stored_sha256": stored,
        "current_sha256": current,
        "verified": verified,
    }
