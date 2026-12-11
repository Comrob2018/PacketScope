import base64
from collections import Counter
import csv
from datetime import datetime
import hashlib
import io
import json
import math
from pathlib import Path
import re
import shutil
import struct
import subprocess
from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import String, cast, func, not_, or_
from sqlalchemy.orm import Session as DbSession

from backend.config import RUNTIME_SETTINGS
from backend.database import get_db, to_db_utc
from backend.ingest.decoder import decode_packet
from backend.ingest.exporter import build_pcap_bytes
from backend.ingest.reader import read_raw_packet
from backend.models import Capture, Packet, Session
from backend.schemas import PacketOut, PaginatedPackets, PaginatedSessions, SessionOut

router = APIRouter(prefix="/api/sessions", tags=["sessions"])


def apply_session_search(query, q: Optional[str]):
    if not q or not q.strip():
        return query
    for raw_part in q.strip().split():
        negate = raw_part.startswith("!") and len(raw_part) > 1
        val = raw_part[1:] if negate else raw_part
        term = f"%{val}%"
        match_expr = or_(
            func.coalesce(Session.src_ip, "").ilike(term),
            func.coalesce(Session.dst_ip, "").ilike(term),
            func.coalesce(Session.service, "").ilike(term),
            func.coalesce(Session.protocol, "").ilike(term),
            func.coalesce(Session.flow_id, "").ilike(term),
            func.coalesce(cast(Session.metadata_json, String), "").ilike(term),
        )
        query = query.filter(not_(match_expr) if negate else match_expr)
    return query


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
        query = query.filter(Session.last_seen >= to_db_utc(start_time))
    if end_time:
        query = query.filter(Session.first_seen <= to_db_utc(end_time))
    query = apply_session_search(query, q)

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


@router.get("/export/csv")
def export_sessions_csv(
    capture_id: Optional[int] = None,
    q: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=10000, ge=1, le=50000),
    db: DbSession = Depends(get_db),
):
    query = db.query(Session)
    if capture_id is not None:
        query = query.filter(Session.capture_id == capture_id)
    if start_time:
        query = query.filter(Session.last_seen >= to_db_utc(start_time))
    if end_time:
        query = query.filter(Session.first_seen <= to_db_utc(end_time))
    query = apply_session_search(query, q)
    items = query.order_by(Session.first_seen.asc()).limit(limit).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "capture_id", "first_seen", "last_seen", "duration", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "service", "tcp_state", "packet_count", "byte_count", "flow_id"])
    for s in items:
        writer.writerow([s.id, s.capture_id, s.first_seen.isoformat(), s.last_seen.isoformat(), s.duration, s.src_ip or "", s.src_port or "", s.dst_ip or "", s.dst_port or "", s.protocol, s.service or "", s.tcp_state or "", s.packet_count, s.byte_count, s.flow_id])
    return Response(content=buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="sessions_export.csv"'})


@router.get("/export/jsonl")
def export_sessions_jsonl(
    capture_id: Optional[int] = None,
    q: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=10000, ge=1, le=50000),
    db: DbSession = Depends(get_db),
):
    query = db.query(Session)
    if capture_id is not None:
        query = query.filter(Session.capture_id == capture_id)
    if start_time:
        query = query.filter(Session.last_seen >= to_db_utc(start_time))
    if end_time:
        query = query.filter(Session.first_seen <= to_db_utc(end_time))
    query = apply_session_search(query, q)
    items = query.order_by(Session.first_seen.asc()).limit(limit).all()
    lines = [json.dumps(SessionOut.model_validate(s).model_dump(mode="json")) for s in items]
    return Response(content="\n".join(lines), media_type="application/x-ndjson", headers={"Content-Disposition": 'attachment; filename="sessions_export.jsonl"'})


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


def _redact_text(text: str) -> str:
    if not RUNTIME_SETTINGS.get("redact_pii"):
        return text
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", text)
    text = re.sub(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1[REDACTED_TOKEN]", text, flags=re.IGNORECASE)
    return text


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
                "text": _redact_text(payload.decode("utf-8", errors="replace")),
                "hex": payload.hex(),
            }
        )

    decrypted_text = None
    enc_status = (sess.metadata_json or {}).get("encryption_status", "Cleartext")
    tshark_bin = shutil.which("tshark") or (r"C:\Program Files\Wireshark\tshark.exe" if Path(r"C:\Program Files\Wireshark\tshark.exe").exists() else None)
    if capture.keylog_path and Path(capture.keylog_path).exists() and tshark_bin and sess.protocol == "TCP":
        try:
            frame_list = ",".join(str(p.capture_index + 1) for p in packets[:200])
            out = subprocess.check_output(
                [
                    tshark_bin, "-r", capture.file_path,
                    "-o", f"tls.keylog_file:{capture.keylog_path}",
                    "-Y", f"frame.number in {{{frame_list}}} && (http || http2 || tls.app_data)",
                    "-T", "fields", "-e", "http.request.method", "-e", "http.request.uri", "-e", "http.file_data",
                ],
                text=True,
                timeout=8,
                stderr=subprocess.DEVNULL,
            )
            if out.strip():
                decrypted_text = _redact_text(out.strip())
                enc_status = "Decrypted (Keylog)"
        except Exception:
            pass

    websocket_frames: list[dict[str, Any]] = []
    http2_frames: list[dict[str, Any]] = []
    if b"upgrade: websocket" in bytes(combined_client + combined_server).lower():
        for seg in final_segments:
            pl = seg["payload"]
            if pl.startswith((b"GET ", b"HTTP/")):
                hdr_end = pl.find(b"\r\n\r\n")
                if hdr_end != -1:
                    pl = pl[hdr_end + 4 :]
            if pl:
                websocket_frames.extend(_parse_websocket_frames(pl, seg["direction"]))
    if bytes(combined_client).startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
        http2_frames.extend(_parse_http2_frames(bytes(combined_client), "client"))
        http2_frames.extend(_parse_http2_frames(bytes(combined_server), "server"))

    return {
        "session_id": sess.id,
        "flow_id": sess.flow_id,
        "client_bytes_total": len(combined_client),
        "server_bytes_total": len(combined_server),
        "retransmissions": retransmissions,
        "gaps": gaps,
        "encryption_status": enc_status,
        "keylog_attached": bool(capture.keylog_path),
        "tshark_available": bool(tshark_bin),
        "decrypted_text": decrypted_text,
        "websocket_frames": websocket_frames,
        "http2_frames": http2_frames,
        "chunks": chunks,
    }


WS_OPCODES = {0x0: "Continuation", 0x1: "Text", 0x2: "Binary", 0x8: "Close", 0x9: "Ping", 0xA: "Pong"}
H2_FRAME_TYPES = {
    0x0: "DATA", 0x1: "HEADERS", 0x2: "PRIORITY", 0x3: "RST_STREAM",
    0x4: "SETTINGS", 0x5: "PUSH_PROMISE", 0x6: "PING", 0x7: "GOAWAY",
    0x8: "WINDOW_UPDATE", 0x9: "CONTINUATION",
}


def _parse_websocket_frames(data: bytes, direction: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    pos = 0
    while pos + 2 <= len(data):
        b0, b1 = data[pos], data[pos + 1]
        pos += 2
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        plen = b1 & 0x7F
        if plen == 126:
            if pos + 2 > len(data):
                break
            plen = struct.unpack("!H", data[pos : pos + 2])[0]
            pos += 2
        elif plen == 127:
            if pos + 8 > len(data):
                break
            plen = struct.unpack("!Q", data[pos : pos + 8])[0]
            pos += 8
        mask_key = b""
        if masked:
            if pos + 4 > len(data):
                break
            mask_key = data[pos : pos + 4]
            pos += 4
        if pos + plen > len(data):
            break
        raw_pl = data[pos : pos + plen]
        pos += plen
        if masked and mask_key:
            raw_pl = bytes(b ^ mask_key[i % 4] for i, b in enumerate(raw_pl))
        frames.append(
            {
                "direction": direction,
                "fin": fin,
                "opcode": WS_OPCODES.get(opcode, f"0x{opcode:x}"),
                "length": plen,
                "text": raw_pl.decode("utf-8", errors="replace"),
            }
        )
    return frames


def _parse_http2_frames(data: bytes, direction: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    pos = 24 if data.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") else 0
    while pos + 9 <= len(data):
        flen = int.from_bytes(data[pos : pos + 3], "big")
        ftype = data[pos + 3]
        flags = data[pos + 4]
        stream_id = struct.unpack("!I", data[pos + 5 : pos + 9])[0] & 0x7FFFFFFF
        pos += 9
        if pos + flen > len(data):
            break
        pos += flen
        frames.append(
            {
                "direction": direction,
                "type": H2_FRAME_TYPES.get(ftype, f"0x{ftype:02x}"),
                "flags": f"0x{flags:02x}",
                "stream_id": stream_id,
                "length": flen,
            }
        )
    return frames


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
    if not RUNTIME_SETTINGS.get("carve_http", True):
        return []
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

            magic_type = _detect_magic_type(body)
            entropy = _shannon_entropy_bytes(body)
            magic_mismatch = bool(
                magic_type in ("PE/EXE", "ELF", "ZIP/Office")
                and (ct.startswith("text/") or ct.startswith("image/"))
            )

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
                    "magic_type": magic_type,
                    "entropy": entropy,
                    "magic_mismatch": magic_mismatch,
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


def _detect_magic_type(data: bytes) -> Optional[str]:
    if data.startswith(b"MZ"):
        return "PE/EXE"
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data.startswith(b"%PDF-"):
        return "PDF"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP/Office"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\x1f\x8b"):
        return "GZIP"
    return None


def _shannon_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def _get_session_stream_bytes(db: DbSession, session_id: int) -> tuple[Session, bytes]:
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
    buf = bytearray()
    for p in packets:
        raw = read_raw_packet(capture.file_path, p.raw_offset, p.raw_length)
        dec = decode_packet(raw, linktype=p.linktype)
        if dec.get("app_payload"):
            buf.extend(dec["app_payload"])
    return sess, bytes(buf)


@router.get("/{session_id}/strings")
def extract_session_strings(session_id: int, min_len: int = Query(default=4, ge=3, le=32), db: DbSession = Depends(get_db)):
    _sess, data = _get_session_stream_bytes(db, session_id)
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
    strings = [m.group(0).decode("ascii", errors="replace") for m in pattern.finditer(data)][:500]
    joined = "\n".join(strings)
    urls = sorted(set(re.findall(r"https?://[^\s'\"<>]+", joined)))[:50]
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", joined)))[:50]
    return {
        "session_id": session_id,
        "count": len(strings),
        "urls": urls,
        "ips": ips,
        "strings": strings,
    }


@router.get("/{session_id}/credentials")
def extract_session_credentials(session_id: int, db: DbSession = Depends(get_db)):
    _sess, data = _get_session_stream_bytes(db, session_id)
    text = data.decode("latin-1", errors="replace")
    findings: list[dict[str, str]] = []
    redact = bool(RUNTIME_SETTINGS.get("redact_pii"))

    for m in re.finditer(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", text, re.IGNORECASE):
        raw_b64 = m.group(1)
        try:
            decoded = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
        except Exception:
            decoded = raw_b64
        findings.append({"type": "HTTP Basic Auth", "value": "[REDACTED]" if redact else decoded})

    for m in re.finditer(r"Authorization:\s*Bearer\s+([A-Za-z0-9\-._~+/]+=*)", text, re.IGNORECASE):
        findings.append({"type": "Bearer Token", "value": "[REDACTED]" if redact else m.group(1)})

    for m in re.finditer(r"^(USER|PASS)\s+(.+)$", text, re.MULTILINE | re.IGNORECASE):
        val = f"{m.group(1).upper()} {'[REDACTED]' if redact and m.group(1).upper() == 'PASS' else m.group(2).strip()}"
        findings.append({"type": "FTP Credential", "value": val})

    for m in re.finditer(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", text):
        findings.append({"type": "Private Key Header", "value": m.group(0)})

    return {"session_id": session_id, "count": len(findings), "findings": findings}
