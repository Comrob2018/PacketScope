from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from backend.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Capture(Base):
    __tablename__ = "captures"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    file_path = Column(String(1024), nullable=False)
    file_size = Column(Integer, nullable=False, default=0)
    file_format = Column(String(16), nullable=False, default="pcap")
    start_time = Column(DateTime(timezone=True), nullable=True)
    end_time = Column(DateTime(timezone=True), nullable=True)
    packet_count = Column(Integer, nullable=False, default=0)
    processed_packets = Column(Integer, nullable=False, default=0)
    progress_pct = Column(Float, nullable=False, default=0.0)
    session_count = Column(Integer, nullable=False, default=0)
    linktype = Column(Integer, nullable=False, default=1)
    interface = Column(String(128), nullable=True)
    status = Column(String(32), nullable=False, default="pending")
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)

    packets = relationship("Packet", back_populates="capture", cascade="all, delete-orphan")
    sessions = relationship("Session", back_populates="capture", cascade="all, delete-orphan")


class Packet(Base):
    __tablename__ = "packets"

    id = Column(Integer, primary_key=True, index=True)
    capture_id = Column(Integer, ForeignKey("captures.id", ondelete="CASCADE"), nullable=False)
    capture_index = Column(Integer, nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False)
    src_ip = Column(String(64), nullable=True)
    dst_ip = Column(String(64), nullable=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(32), nullable=False)
    transport_protocol = Column(String(32), nullable=True)
    packet_length = Column(Integer, nullable=False)
    tcp_flags = Column(String(64), nullable=True)
    info = Column(Text, nullable=True)
    flow_id = Column(String(256), nullable=False)
    raw_offset = Column(Integer, nullable=False)
    raw_length = Column(Integer, nullable=False)
    linktype = Column(Integer, nullable=False, default=1)
    metadata_json = Column(JSON, nullable=True)

    capture = relationship("Capture", back_populates="packets")

    __table_args__ = (
        Index("ix_packets_capture_index", "capture_id", "capture_index"),
        Index("ix_packets_timestamp", "timestamp"),
        Index("ix_packets_src_ip", "src_ip"),
        Index("ix_packets_dst_ip", "dst_ip"),
        Index("ix_packets_src_port", "src_port"),
        Index("ix_packets_dst_port", "dst_port"),
        Index("ix_packets_protocol", "protocol"),
        Index("ix_packets_flow_id", "flow_id"),
    )


class Session(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, index=True)
    capture_id = Column(Integer, ForeignKey("captures.id", ondelete="CASCADE"), nullable=False)
    flow_id = Column(String(256), nullable=False)
    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)
    src_ip = Column(String(64), nullable=True)
    dst_ip = Column(String(64), nullable=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(32), nullable=False)
    packet_count = Column(Integer, nullable=False, default=0)
    byte_count = Column(Integer, nullable=False, default=0)
    client_packets = Column(Integer, nullable=False, default=0)
    server_packets = Column(Integer, nullable=False, default=0)
    client_bytes = Column(Integer, nullable=False, default=0)
    server_bytes = Column(Integer, nullable=False, default=0)
    duration = Column(Float, nullable=False, default=0.0)
    service = Column(String(64), nullable=True)
    tcp_state = Column(String(64), nullable=True)
    metadata_json = Column(JSON, nullable=True)

    capture = relationship("Capture", back_populates="sessions")

    __table_args__ = (
        Index("ix_sessions_capture_flow", "capture_id", "flow_id"),
        Index("ix_sessions_first_seen", "first_seen"),
        Index("ix_sessions_src_ip", "src_ip"),
        Index("ix_sessions_dst_ip", "dst_ip"),
        Index("ix_sessions_protocol", "protocol"),
        Index("ix_sessions_service", "service"),
    )


class IOCEntry(Base):
    __tablename__ = "ioc_entries"

    id = Column(Integer, primary_key=True, index=True)
    ioc_type = Column(String(32), nullable=False)  # ip, domain, ja3, sha256
    value = Column(String(512), nullable=False, index=True)
    label = Column(String(128), nullable=False, default="ioc")
    severity = Column(String(32), nullable=False, default="high")
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SignatureRule(Base):
    __tablename__ = "signature_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), nullable=False, unique=True)
    pattern = Column(Text, nullable=False)
    pattern_type = Column(String(32), nullable=False, default="contains")  # contains, regex, hex
    severity = Column(String(32), nullable=False, default="medium")
    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AnalystNote(Base):
    __tablename__ = "analyst_notes"

    id = Column(Integer, primary_key=True, index=True)
    target_type = Column(String(32), nullable=False)  # packet, session
    target_id = Column(Integer, nullable=False, index=True)
    note = Column(Text, nullable=False, default="")
    bookmarked = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
