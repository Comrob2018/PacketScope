from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict


class CaptureOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    filename: str
    file_size: int
    file_format: str
    file_sha256: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    packet_count: int
    processed_packets: int = 0
    progress_pct: float = 0.0
    session_count: int
    linktype: int = 1
    interface: Optional[str] = None
    sensor_name: Optional[str] = None
    legal_hold: bool = False
    keylog_path: Optional[str] = None
    status: str
    error_message: Optional[str] = None
    created_at: datetime


class PacketOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    capture_id: int
    capture_index: int
    timestamp: datetime
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    transport_protocol: Optional[str] = None
    packet_length: int
    tcp_flags: Optional[str] = None
    info: Optional[str] = None
    flow_id: str
    raw_offset: int
    raw_length: int
    metadata_json: Optional[dict[str, Any]] = None


class PacketDetailOut(PacketOut):
    layers: list[dict[str, Any]]
    hex_dump: list[dict[str, Any]]
    raw_hex: str


class SessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    capture_id: int
    flow_id: str
    first_seen: datetime
    last_seen: datetime
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    packet_count: int
    byte_count: int
    client_packets: int
    server_packets: int
    client_bytes: int
    server_bytes: int
    duration: float
    service: Optional[str] = None
    tcp_state: Optional[str] = None
    metadata_json: Optional[dict[str, Any]] = None


class PaginatedPackets(BaseModel):
    total: int
    limit: int
    offset: int
    filter_query: Optional[str] = None
    items: list[PacketOut]


class PaginatedSessions(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[SessionOut]
