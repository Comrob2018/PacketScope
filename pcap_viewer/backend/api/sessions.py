from datetime import datetime
import hashlib
import re
from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import String, cast, or_
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.ingest.decoder import decode_packet
from backend.ingest.exporter import build_pcap_bytes
from backend.ingest.reader import read_raw_packet
from backend.models import Capture, Packet, Session
from backend.schemas import PacketOut, PaginatedPackets, PaginatedSessions, SessionOut

router = APIRouter(prefix="/api/sessions", tags=["sessions"])


@router.get("", response_model=PaginatedSessions)
def search_sessions(
    capture_id: Optional[int] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    ip: Optional[str] = None,
    protocol: Optional[str] = None,
    service: Optional[str] = None,
    q: Optional[str] = Query(default=None, description="Search IP, service, DNS, HTTP host, or TLS SNI"),
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    sort_by: str = Query(default="first_seen", pattern="^(first_seen|byte_count|packet_count|duration)$"),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: DbSession = Depends(get_db),
):
    query = db.query(Session)

    if capture_id is not None:
        query = query.filter(Session.capture_id == capture_id)
    if src_ip:
        query = query.filter(Session.src_ip == src_ip)
    if dst_ip:
        query = query.filter(Session.dst_ip == dst_ip)
    if ip:
        query = query.filter(or_(Session.src_ip == ip, Session.dst_ip == ip))
    if protocol:
        query = query.filter(Session.protocol == protocol.upper())
    if service:
        query = query.filter(Session.service == service.upper())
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

    total = query.count()

    sort_col = {
        "first_seen": Session.first_seen.asc(),
        "byte_count": Session.byte_count.desc(),
        "packet_count": Session.packet_count.desc(),
        "duration": Session.duration.desc(),
    }[sort_by]

    items = query.order_by(sort_col).offset(offset).limit(limit).all()

    return PaginatedSessions(
        total=total,
        limit=limit,
        offset=offset,
        items=[SessionOut.model_validate(item) for item in items],
    )


@router.get("/{session_id}", response_model=SessionOut)
def get_session(session_id: int, db: DbSession = Depends(get_db)):
    sess = db.query(Session).filter(Session.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")
    return sess


@router.get("/{session_id}/packets", response_model=PaginatedPackets)
def get_session_packets(
    session_id: int,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: DbSession = Depends(get_db),
):
    sess = db.query(Session).filter(Session.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    query = db.query(Packet).filter(
        Packet.capture_id == sess.capture_id,
        Packet.flow_id == sess.flow_id,
    )
    total = query.count()
    items = query.order_by(Packet.capture_index.asc()).offset(offset).limit(limit).all()
    return PaginatedPackets(
        total=total,
        limit=limit,
        offset=offset,
        items=[PacketOut.model_validate(item) for item in items],
    )


@router.get("/{session_id}/pcap")
def export_session_pcap(session_id: int, db: DbSession = Depends(get_db)):
    sess = db.query(Session).filter(Session.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")
    capture = db.query(Capture).filter(Capture.id == sess.capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")

    packets = (
        db.query(Packet)
        .filter(Packet.capture_id == sess.capture_id, Packet.flow_id == sess.flow_id)
        .order_by(Packet.capture_index.asc())
        .all()
    )
    pcap_bytes = build_pcap_bytes(packets, {capture.id: capture.file_path}, linktype=capture.linktype)
    return Response(
        content=pcap_bytes,
        media_type="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": f'attachment; filename="session_{session_id}.pcap"'},
    )


def _reassemble_tcp_direction(segments: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int, int]:
    """Order TCP segments by sequence number, deduplicate retransmissions, and detect gaps."""
    if not segments:
        return [], 0, 0
    ordered = sorted(segments, key=lambda s: (s["seq"], s["capture_index"]))
    result: list[dict[str, Any]] = []
    retransmissions = 0
    gaps = 0
    expected_next_seq: Optional[int] = None

    for seg in ordered:
        seq = seg["seq"]
        payload = seg["payload"]
        plen = len(payload)

        if expected_next_seq is None:
            result.append(seg)
            expected_next_seq = (seq + plen) & 0xFFFFFFFF
            continue

        # Signed 32-bit difference from expected_next_seq
        diff = (seq - expected_next_seq) & 0xFFFFFFFF
        if diff >= 0x80000000:
            diff -= 0x100000000

        if diff < 0:
            overlap = -diff
            if overlap >= plen:
                retransmissions += 1
                continue
            # Partial retransmission / overlap: trim already-seen prefix
            retransmissions += 1
            trimmed = dict(seg)
            trimmed["payload"] = payload[overlap:]
            trimmed["trimmed_overlap"] = overlap
            result.append(trimmed)
            expected_next_seq = (seq + plen) & 0xFFFFFFFF
        elif diff > 0:
            gaps += 1
            seg_copy = dict(seg)
            seg_copy["gap_before"] = diff
            result.append(seg_copy)
            expected_next_seq = (seq + plen) & 0xFFFFFFFF
        else:
            result.append(seg)
            expected_next_seq = (seq + plen) & 0xFFFFFFFF

    return result, retransmissions, gaps


@router.get("/{session_id}/payload")
def get_session_payload(session_id: int, db: DbSession = Depends(get_db)):
    sess = db.query(Session).filter(Session.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    capture = db.query(Capture).filter(Capture.id == sess.capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")

    packets = (
        db.query(Packet)
        .filter(Packet.capture_id == sess.capture_id, Packet.flow_id == sess.flow_id)
        .order_by(Packet.capture_index.asc())
        .all()
    )

    raw_segments: list[dict[str, Any]] = []
    for pkt in packets:
        raw_bytes = read_raw_packet(capture.file_path, pkt.raw_offset, pkt.raw_length)
        decoded = decode_packet(raw_bytes, linktype=pkt.linktype)
        payload = decoded.get("app_payload") or b""
        if not payload:
            continue
        direction = "client" if (pkt.src_ip == sess.src_ip and pkt.src_port == sess.src_port) else "server"
        raw_segments.append(
            {
                "capture_index": pkt.capture_index,
                "timestamp": pkt.timestamp.isoformat(),
                "direction": direction,
                "src": f"{pkt.src_ip}:{pkt.src_port}" if pkt.src_port else pkt.src_ip,
                "dst": f"{pkt.dst_ip}:{pkt.dst_port}" if pkt.dst_port else pkt.dst_ip,
                "seq": decoded.get("tcp_seq"),
                "payload": payload,
            }
        )

    retransmissions = 0
    gaps = 0
    if sess.protocol == "TCP" and all(s["seq"] is not None for s in raw_segments):
        client_segs, c_retx, c_gaps = _reassemble_tcp_direction(
            [s for s in raw_segments if s["direction"] == "client"]
        )
        server_segs, s_retx, s_gaps = _reassemble_tcp_direction(
            [s for s in raw_segments if s["direction"] == "server"]
        )
        retransmissions = c_retx + s_retx
        gaps = c_gaps + s_gaps
        final_segments = sorted(client_segs + server_segs, key=lambda s: s["capture_index"])
    else:
        final_segments = raw_segments

    chunks = []
    combined_client = bytearray()
    combined_server = bytearray()

    for seg in final_segments:
        payload = seg["payload"]
        if seg["direction"] == "client":
            combined_client.extend(payload)
        else:
            combined_server.extend(payload)
        chunks.append(
            {
                "capture_index": seg["capture_index"],
                "timestamp": seg["timestamp"],
                "direction": seg["direction"],
                "src": seg["src"],
                "dst": seg["dst"],
                "length": len(payload),
                "gap_before": seg.get("gap_before", 0),
                "text": payload.decode("utf-8", errors="replace"),
                "hex": payload.hex(),
            }
        )

    return {
        "session_id": sess.id,
        "flow_id": sess.flow_id,
        "client_bytes_total": len(combined_client),
        "server_bytes_total": len(combined_server),
        "retransmissions": retransmissions,
        "gaps": gaps,
        "chunks": chunks,
    }


def _decode_chunked_body(raw_body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw_body):
        crlf = raw_body.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = raw_body[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_line, 16)
        except ValueError:
            break
        pos = crlf + 2
        if chunk_len == 0:
            break
        out.extend(raw_body[pos : pos + chunk_len])
        pos += chunk_len + 2
    return bytes(out) if out else raw_body


def _carve_http_artifacts(db: DbSession, session_id: int) -> list[dict[str, Any]]:
    sess = db.query(Session).filter(Session.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")
    capture = db.query(Capture).filter(Capture.id == sess.capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")

    packets = (
        db.query(Packet)
        .filter(Packet.capture_id == sess.capture_id, Packet.flow_id == sess.flow_id)
        .order_by(Packet.capture_index.asc())
        .all()
    )

    dir_streams: dict[str, bytearray] = {"client": bytearray(), "server": bytearray()}
    raw_segments: list[dict[str, Any]] = []
    for pkt in packets:
        raw_bytes = read_raw_packet(capture.file_path, pkt.raw_offset, pkt.raw_length)
        decoded = decode_packet(raw_bytes, linktype=pkt.linktype)
        payload = decoded.get("app_payload") or b""
        if not payload:
            continue
        direction = "client" if (pkt.src_ip == sess.src_ip and pkt.src_port == sess.src_port) else "server"
        raw_segments.append({"capture_index": pkt.capture_index, "direction": direction, "seq": decoded.get("tcp_seq"), "payload": payload})

    if sess.protocol == "TCP" and all(s["seq"] is not None for s in raw_segments):
        c_segs, _, _ = _reassemble_tcp_direction([s for s in raw_segments if s["direction"] == "client"])
        s_segs, _, _ = _reassemble_tcp_direction([s for s in raw_segments if s["direction"] == "server"])
        for s in c_segs:
            dir_streams["client"].extend(s["payload"])
        for s in s_segs:
            dir_streams["server"].extend(s["payload"])
    else:
        for s in raw_segments:
            dir_streams[s["direction"]].extend(s["payload"])

    artifacts: list[dict[str, Any]] = []
    for direction, stream_buf in dir_streams.items():
        data = bytes(stream_buf)
        pos = 0
        while pos < len(data):
            hdr_end = data.find(b"\r\n\r\n", pos)
            if hdr_end == -1:
                break
            hdr_block = data[pos:hdr_end].decode("latin-1", errors="replace")
            lines = hdr_block.split("\r\n")
            first_line = lines[0] if lines else ""
            if not (first_line.startswith("HTTP/") or any(first_line.startswith(m.decode()) for m in (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH "))):
                break
            headers: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            body_start = hdr_end + 4
            if "content-length" in headers and headers["content-length"].isdigit():
                clen = int(headers["content-length"])
                body = data[body_start : body_start + clen]
                pos = body_start + clen
            elif "chunked" in headers.get("transfer-encoding", "").lower():
                end_marker = data.find(b"\r\n0\r\n\r\n", body_start)
                raw_chunked = data[body_start : end_marker + 7] if end_marker != -1 else data[body_start:]
                body = _decode_chunked_body(raw_chunked)
                pos = (end_marker + 7) if end_marker != -1 else len(data)
            else:
                body = data[body_start:]
                pos = len(data)

            if not body:
                continue

            filename = None
            cd = headers.get("content-disposition", "")
            m = re.search(r'filename="?([^";]+)"?', cd)
            if m:
                filename = m.group(1)
            elif first_line and not first_line.startswith("HTTP/"):
                parts = first_line.split(" ")
                if len(parts) >= 2:
                    filename = parts[1].split("/")[-1].split("?")[0] or None

            ct = headers.get("content-type", "application/octet-stream").split(";")[0].strip()
            if not filename:
                ext = ct.split("/")[-1].split("+")[0] if "/" in ct else "bin"
                filename = f"artifact_{len(artifacts)}.{ext}"

            artifacts.append(
                {
                    "index": len(artifacts),
                    "direction": direction,
                    "http_summary": first_line,
                    "content_type": ct,
                    "filename": filename,
                    "size": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "md5": hashlib.md5(body).hexdigest(),
                    "preview": body[:256].decode("utf-8", errors="replace"),
                    "raw_bytes": body,
                }
            )

    return artifacts


@router.get("/{session_id}/artifacts")
def list_session_artifacts(session_id: int, db: DbSession = Depends(get_db)):
    artifacts = _carve_http_artifacts(db, session_id)
    return {
        "session_id": session_id,
        "count": len(artifacts),
        "items": [{k: v for k, v in a.items() if k != "raw_bytes"} for a in artifacts],
    }


@router.get("/{session_id}/artifacts/{artifact_idx}/download")
def download_session_artifact(session_id: int, artifact_idx: int, db: DbSession = Depends(get_db)):
    artifacts = _carve_http_artifacts(db, session_id)
    if artifact_idx < 0 or artifact_idx >= len(artifacts):
        raise HTTPException(status_code=404, detail="Artifact not found")
    art = artifacts[artifact_idx]
    return Response(
        content=art["raw_bytes"],
        media_type=art["content_type"] or "application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{art["filename"]}"'},
    )
