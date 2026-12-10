import csv
from datetime import datetime
import io
import json
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import or_
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.filters.lexer import FilterSyntaxError
from backend.filters.parser import parse_display_filter
from backend.ingest.decoder import decode_packet_layers, format_hex_dump
from backend.ingest.exporter import build_pcap_bytes
from backend.ingest.reader import read_raw_packet
from backend.models import Capture, Packet
from backend.schemas import PacketDetailOut, PacketOut, PaginatedPackets

router = APIRouter(prefix="/api/packets", tags=["packets"])


def _build_packet_query(
    db: DbSession,
    capture_id: Optional[int],
    src_ip: Optional[str],
    dst_ip: Optional[str],
    ip: Optional[str],
    protocol: Optional[str],
    flow_id: Optional[str],
    filter_expr: Optional[str],
    start_time: Optional[datetime],
    end_time: Optional[datetime],
):
    query = db.query(Packet)

    if capture_id is not None:
        query = query.filter(Packet.capture_id == capture_id)
    if src_ip:
        query = query.filter(Packet.src_ip == src_ip)
    if dst_ip:
        query = query.filter(Packet.dst_ip == dst_ip)
    if ip:
        query = query.filter(or_(Packet.src_ip == ip, Packet.dst_ip == ip))
    if protocol:
        proto_upper = protocol.upper()
        query = query.filter(
            or_(Packet.protocol == proto_upper, Packet.transport_protocol == proto_upper)
        )
    if flow_id:
        query = query.filter(Packet.flow_id == flow_id)
    if start_time:
        query = query.filter(Packet.timestamp >= start_time)
    if end_time:
        query = query.filter(Packet.timestamp <= end_time)

    if filter_expr and filter_expr.strip():
        cap_start = None
        if capture_id is not None:
            cap = db.query(Capture.start_time).filter(Capture.id == capture_id).first()
            if cap:
                cap_start = cap[0]
        try:
            expr = parse_display_filter(filter_expr.strip(), capture_start_time=cap_start)
            query = query.filter(expr)
        except FilterSyntaxError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid display filter: {exc}") from exc

    return query


@router.get("", response_model=PaginatedPackets)
def search_packets(
    capture_id: Optional[int] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    ip: Optional[str] = None,
    protocol: Optional[str] = None,
    flow_id: Optional[str] = None,
    filter: Optional[str] = Query(default=None, description="Wireshark-style display filter"),
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: DbSession = Depends(get_db),
):
    query = _build_packet_query(
        db, capture_id, src_ip, dst_ip, ip, protocol, flow_id, filter, start_time, end_time
    )
    total = query.count()
    items = (
        query.order_by(Packet.capture_id.asc(), Packet.capture_index.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return PaginatedPackets(
        total=total,
        limit=limit,
        offset=offset,
        filter_query=filter,
        items=[PacketOut.model_validate(item) for item in items],
    )


@router.get("/export")
def export_packets_pcap(
    capture_id: Optional[int] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    ip: Optional[str] = None,
    protocol: Optional[str] = None,
    flow_id: Optional[str] = None,
    filter: Optional[str] = Query(default=None, description="Wireshark-style display filter"),
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=10000, ge=1, le=50000),
    db: DbSession = Depends(get_db),
):
    query = _build_packet_query(
        db, capture_id, src_ip, dst_ip, ip, protocol, flow_id, filter, start_time, end_time
    )
    packets = query.order_by(Packet.capture_id.asc(), Packet.capture_index.asc()).limit(limit).all()
    cap_ids = {p.capture_id for p in packets}
    caps = db.query(Capture).filter(Capture.id.in_(cap_ids)).all() if cap_ids else []
    file_paths = {c.id: c.file_path for c in caps}
    linktype = caps[0].linktype if caps else 1

    pcap_bytes = build_pcap_bytes(packets, file_paths, linktype=linktype)
    return Response(
        content=pcap_bytes,
        media_type="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": 'attachment; filename="filtered_export.pcap"'},
    )


@router.get("/export/csv")
def export_packets_csv(
    capture_id: Optional[int] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    ip: Optional[str] = None,
    protocol: Optional[str] = None,
    flow_id: Optional[str] = None,
    filter: Optional[str] = Query(default=None),
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=10000, ge=1, le=50000),
    db: DbSession = Depends(get_db),
):
    query = _build_packet_query(db, capture_id, src_ip, dst_ip, ip, protocol, flow_id, filter, start_time, end_time)
    packets = query.order_by(Packet.capture_id.asc(), Packet.capture_index.asc()).limit(limit).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "capture_id", "capture_index", "timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "packet_length", "tcp_flags", "flow_id", "info"])
    for p in packets:
        writer.writerow([p.id, p.capture_id, p.capture_index, p.timestamp.isoformat(), p.src_ip or "", p.src_port or "", p.dst_ip or "", p.dst_port or "", p.protocol, p.packet_length, p.tcp_flags or "", p.flow_id, p.info or ""])
    return Response(content=buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="packets_export.csv"'})


@router.get("/export/jsonl")
def export_packets_jsonl(
    capture_id: Optional[int] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    ip: Optional[str] = None,
    protocol: Optional[str] = None,
    flow_id: Optional[str] = None,
    filter: Optional[str] = Query(default=None),
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=10000, ge=1, le=50000),
    db: DbSession = Depends(get_db),
):
    query = _build_packet_query(db, capture_id, src_ip, dst_ip, ip, protocol, flow_id, filter, start_time, end_time)
    packets = query.order_by(Packet.capture_id.asc(), Packet.capture_index.asc()).limit(limit).all()
    lines = [json.dumps(PacketOut.model_validate(p).model_dump(mode="json")) for p in packets]
    return Response(content="\n".join(lines), media_type="application/x-ndjson", headers={"Content-Disposition": 'attachment; filename="packets_export.jsonl"'})


@router.get("/{packet_id}", response_model=PacketDetailOut)
def get_packet_detail(packet_id: int, db: DbSession = Depends(get_db)):
    pkt = db.query(Packet).filter(Packet.id == packet_id).first()
    if not pkt:
        raise HTTPException(status_code=404, detail="Packet not found")

    capture = db.query(Capture).filter(Capture.id == pkt.capture_id).first()
    if not capture:
        raise HTTPException(status_code=404, detail="Capture not found")

    try:
        raw_bytes = read_raw_packet(capture.file_path, pkt.raw_offset, pkt.raw_length)
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Failed to read raw packet bytes: {exc}") from exc

    layers = decode_packet_layers(raw_bytes, pkt.capture_index, pkt.timestamp, linktype=pkt.linktype)
    hex_dump = format_hex_dump(raw_bytes)

    pkt_data = PacketOut.model_validate(pkt).model_dump()
    return PacketDetailOut(
        **pkt_data,
        layers=layers,
        hex_dump=hex_dump,
        raw_hex=raw_bytes.hex(),
    )
