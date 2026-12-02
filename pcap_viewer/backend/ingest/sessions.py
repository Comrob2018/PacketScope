from collections import Counter
from datetime import datetime
import math
from typing import Any, Optional
from sqlalchemy.orm import Session as DbSession

from backend.models import Capture, Packet, Session
from backend.ingest.reader import iter_capture_packets
from backend.ingest.decoder import classify_ip, decode_packet


PORT_SERVICE_MAP = {
    # Core / Legacy / Infra
    20: "FTP",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    88: "KERBEROS",
    110: "POP3",
    123: "NTP",
    135: "RPC",
    137: "NETBIOS",
    138: "NETBIOS",
    139: "NETBIOS",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP",
    389: "LDAP",
    443: "TLS",
    445: "SMB",
    465: "SMTPS",
    500: "IPSEC",
    514: "SYSLOG",
    587: "SMTP",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1194: "OPENVPN",
    1433: "MSSQL",
    1521: "ORACLE",
    2049: "NFS",
    2375: "DOCKER",
    2376: "DOCKER",
    3306: "MYSQL",
    3389: "RDP",
    4444: "METASPLOIT",
    4500: "IPSEC",
    5353: "MDNS",
    5432: "POSTGRES",
    5900: "VNC",
    5985: "WINRM",
    5986: "WINRM",
    6379: "REDIS",
    8080: "HTTP",
    8443: "TLS",
    9200: "ELASTICSEARCH",
    27017: "MONGODB",
    51820: "WIREGUARD",
    # ICS / OT Protocols
    102: "S7COMM",
    502: "MODBUS",
    789: "CRIMSON",
    1911: "FOX",
    2222: "ETHERNET_IP",
    2404: "IEC104",
    4840: "OPCUA",
    18245: "GE_SRTP",
    20000: "DNP3",
    44818: "ETHERNET_IP",
    47808: "BACNET",
}

ICS_OT_SERVICES = {
    "S7COMM",
    "MODBUS",
    "CRIMSON",
    "FOX",
    "ETHERNET_IP",
    "IEC104",
    "OPCUA",
    "GE_SRTP",
    "DNP3",
    "BACNET",
}


class _SessionAccumulator:
    def __init__(
        self,
        flow_id: str,
        first_seen: datetime,
        src_ip: Optional[str],
        dst_ip: Optional[str],
        src_port: Optional[int],
        dst_port: Optional[int],
        protocol: str,
    ):
        self.flow_id = flow_id
        self.first_seen = first_seen
        self.last_seen = first_seen
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.packet_count = 0
        self.byte_count = 0
        self.client_packets = 0
        self.server_packets = 0
        self.client_bytes = 0
        self.server_bytes = 0
        self.service: Optional[str] = None
        self.seen_syn = False
        self.seen_syn_ack = False
        self.seen_fin = False
        self.seen_rst = False
        self.dns_queries: list[str] = []
        self.http_hosts: list[str] = []
        self.http_methods: list[str] = []
        self.http_uris: list[str] = []
        self.http_statuses: list[int] = []
        self.http_user_agents: list[str] = []
        self.tls_snis: list[str] = []
        self.tls_versions: list[str] = []
        self.tls_ja3: list[str] = []
        self.tls_ja3s: list[str] = []
        self.tls_cert_subjects: list[str] = []
        self.extra_tags: list[str] = []

    def update(self, decoded: dict[str, Any], ts: datetime) -> None:
        if ts < self.first_seen:
            self.first_seen = ts
        if ts > self.last_seen:
            self.last_seen = ts

        pkt_len = decoded["packet_length"]
        self.packet_count += 1
        self.byte_count += pkt_len

        if decoded["src_ip"] == self.src_ip and decoded["src_port"] == self.src_port:
            self.client_packets += 1
            self.client_bytes += pkt_len
        else:
            self.server_packets += 1
            self.server_bytes += pkt_len

        flags = decoded.get("tcp_flags") or ""
        if flags:
            flag_set = set(flags.split(","))
            if "SYN" in flag_set and "ACK" in flag_set:
                self.seen_syn_ack = True
            elif "SYN" in flag_set:
                self.seen_syn = True
            if "FIN" in flag_set:
                self.seen_fin = True
            if "RST" in flag_set:
                self.seen_rst = True

        proto = decoded["protocol"]
        if proto in ("HTTP", "TLS", "DNS", "SSH", "NTP", "DHCP"):
            self.service = proto
        elif not self.service:
            for p in (decoded.get("dst_port"), decoded.get("src_port")):
                if p in PORT_SERVICE_MAP:
                    self.service = PORT_SERVICE_MAP[p]
                    break

        meta = decoded.get("metadata_json") or {}
        if "dns_qry_name" in meta and meta["dns_qry_name"] not in self.dns_queries:
            self.dns_queries.append(meta["dns_qry_name"])
        if "http_host" in meta and meta["http_host"] not in self.http_hosts:
            self.http_hosts.append(meta["http_host"])
        if "http_method" in meta and meta["http_method"] not in self.http_methods:
            self.http_methods.append(meta["http_method"])
        if "http_uri" in meta and meta["http_uri"] not in self.http_uris:
            self.http_uris.append(meta["http_uri"])
        if "http_status" in meta and meta["http_status"] not in self.http_statuses:
            self.http_statuses.append(meta["http_status"])
        if "http_user_agent" in meta and meta["http_user_agent"] not in self.http_user_agents:
            self.http_user_agents.append(meta["http_user_agent"])
        if "tls_sni" in meta and meta["tls_sni"] not in self.tls_snis:
            self.tls_snis.append(meta["tls_sni"])
        if "tls_version" in meta and meta["tls_version"] not in self.tls_versions:
            self.tls_versions.append(meta["tls_version"])
        if "tls_ja3" in meta and meta["tls_ja3"] not in self.tls_ja3:
            self.tls_ja3.append(meta["tls_ja3"])
        if "tls_ja3s" in meta and meta["tls_ja3s"] not in self.tls_ja3s:
            self.tls_ja3s.append(meta["tls_ja3s"])
        if "tls_cert_subject" in meta and meta["tls_cert_subject"] not in self.tls_cert_subjects:
            self.tls_cert_subjects.append(meta["tls_cert_subject"])

    def tcp_state(self) -> Optional[str]:
        if self.protocol != "TCP":
            return None
        if self.seen_rst:
            return "RESET"
        if self.seen_fin:
            return "CLOSED"
        if self.seen_syn and self.seen_syn_ack:
            return "ESTABLISHED"
        if self.seen_syn:
            return "SYN_SENT"
        return "ACTIVE"

    def _shannon_entropy(self, s: str) -> float:
        if not s:
            return 0.0
        counts = Counter(s)
        n = len(s)
        return -sum((c / n) * math.log2(c / n) for c in counts.values())

    def _compute_tags(self) -> list[str]:
        tags: list[str] = []
        src_scope = classify_ip(self.src_ip)
        dst_scope = classify_ip(self.dst_ip)
        if src_scope == "internal" and dst_scope == "internal":
            tags.append("internal")
        else:
            if src_scope == "external":
                tags.append("external-src")
            if dst_scope == "external":
                tags.append("external-dst")

        svc = self.service or self.protocol
        if svc == "HTTP" or self.http_methods:
            tags.append("cleartext-http")
            if self.dst_port and self.dst_port not in (80, 8080, 8000, 8888):
                tags.append("non-standard-port")
        elif svc == "TLS" and self.dst_port and self.dst_port not in (443, 8443):
            tags.append("non-standard-port")
        elif svc == "DNS" and self.dst_port and self.dst_port not in (53, 5353):
            tags.append("non-standard-port")

        if self.seen_rst:
            tags.append("tcp-reset")

        if 4444 in (self.src_port, self.dst_port):
            tags.append("metasploit-port")

        if svc in ICS_OT_SERVICES:
            tags.append("ics-ot")

        for qname in self.dns_queries:
            first_label = qname.split(".")[0]
            if len(first_label) >= 30 or self._shannon_entropy(first_label) >= 3.8:
                tags.append("high-entropy-dns")
                break

        for t in self.extra_tags:
            if t not in tags:
                tags.append(t)
        return tags

    def to_model(self, capture_id: int) -> Session:
        duration = max(0.0, (self.last_seen - self.first_seen).total_seconds())
        meta: dict[str, Any] = {}
        if self.dns_queries:
            meta["dns_queries"] = self.dns_queries
        if self.http_hosts:
            meta["http_hosts"] = self.http_hosts
        if self.http_methods:
            meta["http_methods"] = self.http_methods
        if self.http_uris:
            meta["http_uris"] = self.http_uris
        if self.http_statuses:
            meta["http_statuses"] = self.http_statuses
        if self.http_user_agents:
            meta["http_user_agents"] = self.http_user_agents
        if self.tls_snis:
            meta["tls_snis"] = self.tls_snis
        if self.tls_versions:
            meta["tls_versions"] = self.tls_versions
        if self.tls_ja3:
            meta["tls_ja3"] = self.tls_ja3
        if self.tls_ja3s:
            meta["tls_ja3s"] = self.tls_ja3s
        if self.tls_cert_subjects:
            meta["tls_cert_subjects"] = self.tls_cert_subjects
        meta["src_scope"] = classify_ip(self.src_ip)
        meta["dst_scope"] = classify_ip(self.dst_ip)
        tags = self._compute_tags()
        if tags:
            meta["tags"] = tags

        return Session(
            capture_id=capture_id,
            flow_id=self.flow_id,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            src_port=self.src_port,
            dst_port=self.dst_port,
            protocol=self.protocol,
            packet_count=self.packet_count,
            byte_count=self.byte_count,
            client_packets=self.client_packets,
            server_packets=self.server_packets,
            client_bytes=self.client_bytes,
            server_bytes=self.server_bytes,
            duration=round(duration, 6),
            service=self.service or self.protocol,
            tcp_state=self.tcp_state(),
            metadata_json=meta or None,
        )


def ingest_capture(db: DbSession, capture_id: int) -> Capture:
    capture = db.query(Capture).filter(Capture.id == capture_id).first()
    if not capture:
        raise ValueError(f"Capture {capture_id} not found")

    capture.status = "ingesting"
    capture.error_message = None
    db.commit()

    # Clear any prior ingestion data if re-ingesting
    db.query(Packet).filter(Packet.capture_id == capture_id).delete()
    db.query(Session).filter(Session.capture_id == capture_id).delete()
    db.commit()

    try:
        fmt, packet_iter = iter_capture_packets(capture.file_path)
        capture.file_format = fmt

        sessions_map: dict[str, _SessionAccumulator] = {}
        packet_models: list[Packet] = []
        start_time: Optional[datetime] = None
        end_time: Optional[datetime] = None
        first_interface: Optional[str] = None
        first_linktype: int = 1
        packet_count = 0

        for raw_rec in packet_iter:
            decoded = decode_packet(raw_rec.raw_bytes, raw_rec.linktype)
            ts = raw_rec.timestamp
            if start_time is None or ts < start_time:
                start_time = ts
            if end_time is None or ts > end_time:
                end_time = ts
            if first_interface is None and raw_rec.interface_name:
                first_interface = raw_rec.interface_name
            if packet_count == 0:
                first_linktype = raw_rec.linktype

            pkt = Packet(
                capture_id=capture_id,
                capture_index=raw_rec.capture_index,
                timestamp=ts,
                src_ip=decoded["src_ip"],
                dst_ip=decoded["dst_ip"],
                src_port=decoded["src_port"],
                dst_port=decoded["dst_port"],
                protocol=decoded["protocol"],
                transport_protocol=decoded["transport_protocol"],
                packet_length=decoded["packet_length"],
                tcp_flags=decoded["tcp_flags"],
                info=decoded["info"],
                flow_id=decoded["flow_id"],
                raw_offset=raw_rec.raw_offset,
                raw_length=raw_rec.raw_length,
                linktype=raw_rec.linktype,
                metadata_json=decoded["metadata_json"],
            )
            packet_models.append(pkt)
            packet_count += 1

            flow_id = decoded["flow_id"]
            acc = sessions_map.get(flow_id)
            if acc is None:
                acc = _SessionAccumulator(
                    flow_id=flow_id,
                    first_seen=ts,
                    src_ip=decoded["src_ip"],
                    dst_ip=decoded["dst_ip"],
                    src_port=decoded["src_port"],
                    dst_port=decoded["dst_port"],
                    protocol=decoded["transport_protocol"] or decoded["protocol"],
                )
                sessions_map[flow_id] = acc
            acc.update(decoded, ts)

            if len(packet_models) >= 2000:
                db.bulk_save_objects(packet_models)
                packet_models.clear()
                capture.processed_packets = packet_count
                db.commit()

        if packet_models:
            db.bulk_save_objects(packet_models)

        # Port-scan detection post-pass: >= 10 distinct dst_ports from same src_ip -> dst_ip
        pair_ports: dict[tuple[str, str], set[int]] = {}
        for acc in sessions_map.values():
            if acc.src_ip and acc.dst_ip and acc.dst_port is not None:
                pair_ports.setdefault((acc.src_ip, acc.dst_ip), set()).add(acc.dst_port)
        scan_pairs = {pair for pair, ports in pair_ports.items() if len(ports) >= 10}
        for acc in sessions_map.values():
            if (acc.src_ip, acc.dst_ip) in scan_pairs:
                acc.extra_tags.append("port-scan")

        session_models = [acc.to_model(capture_id) for acc in sessions_map.values()]
        if session_models:
            db.bulk_save_objects(session_models)

        capture.start_time = start_time
        capture.end_time = end_time
        capture.packet_count = packet_count
        capture.processed_packets = packet_count
        capture.progress_pct = 100.0
        capture.session_count = len(session_models)
        capture.linktype = first_linktype
        capture.interface = first_interface
        capture.status = "completed"
        db.commit()
        db.refresh(capture)
        return capture

    except Exception as exc:
        db.rollback()
        capture = db.query(Capture).filter(Capture.id == capture_id).first()
        if capture:
            capture.status = "failed"
            capture.error_message = str(exc)
            db.commit()
        raise
