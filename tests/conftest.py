import os
import socket
import struct
import tempfile
from pathlib import Path
import dpkt
import pytest


_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["PCAP_VIEWER_DATA_DIR"] = _TMP_DIR.name
os.environ["PCAP_VIEWER_DB_PATH"] = str(Path(_TMP_DIR.name) / "test.db")


def _eth(src_mac: bytes, dst_mac: bytes, ethertype: int, payload: bytes) -> bytes:
    eth = dpkt.ethernet.Ethernet(src=src_mac, dst=dst_mac, type=ethertype, data=payload)
    return bytes(eth)


def _ipv4_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, flags: int, seq: int, ack: int, payload: bytes = b"") -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, win=65535, data=payload)
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src_ip),
        dst=socket.inet_aton(dst_ip),
        p=dpkt.ip.IP_PROTO_TCP,
        data=tcp,
    )
    ip.len = len(bytes(ip))
    return _eth(b"\x00\x11\x22\x33\x44\x55", b"\x66\x77\x88\x99\xaa\xbb", dpkt.ethernet.ETH_TYPE_IP, bytes(ip))


def _ipv4_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    udp = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    udp.ulen = len(bytes(udp))
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src_ip),
        dst=socket.inet_aton(dst_ip),
        p=dpkt.ip.IP_PROTO_UDP,
        data=udp,
    )
    ip.len = len(bytes(ip))
    return _eth(b"\x00\x11\x22\x33\x44\x55", b"\x66\x77\x88\x99\xaa\xbb", dpkt.ethernet.ETH_TYPE_IP, bytes(ip))


def _ipv4_icmp(src_ip: str, dst_ip: str, icmp_type: int = 8, code: int = 0) -> bytes:
    icmp = dpkt.icmp.ICMP(type=icmp_type, code=code, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"ping"))
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src_ip),
        dst=socket.inet_aton(dst_ip),
        p=dpkt.ip.IP_PROTO_ICMP,
        data=icmp,
    )
    ip.len = len(bytes(ip))
    return _eth(b"\x00\x11\x22\x33\x44\x55", b"\x66\x77\x88\x99\xaa\xbb", dpkt.ethernet.ETH_TYPE_IP, bytes(ip))


def _dns_query(domain: str) -> bytes:
    dns = dpkt.dns.DNS(
        id=0x1234,
        qr=0,
        qd=[dpkt.dns.DNS.Q(name=domain, type=dpkt.dns.DNS_A)],
    )
    return bytes(dns)


def _tls_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    hello_body = (
        b"\x03\x03"  # TLS 1.2
        + b"\x00" * 32  # random
        + b"\x00"  # session_id len
        + struct.pack("!HH", 2, 0x1301)  # cipher suites
        + b"\x01\x00"  # compression
        + extensions
    )
    hs = struct.pack("!B", 1) + len(hello_body).to_bytes(3, "big") + hello_body
    rec = struct.pack("!BHH", 22, 0x0301, len(hs)) + hs
    return rec


def build_sample_packets() -> list[tuple[float, bytes]]:
    t0 = 1700000000.0
    return [
        # 1-4: TCP handshake + HTTP GET + 200 OK
        (t0 + 0.001, _ipv4_tcp("10.0.0.10", "93.184.216.34", 50001, 80, dpkt.tcp.TH_SYN, 1000, 0)),
        (t0 + 0.010, _ipv4_tcp("93.184.216.34", "10.0.0.10", 80, 50001, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, 2000, 1001)),
        (t0 + 0.020, _ipv4_tcp("10.0.0.10", "93.184.216.34", 50001, 80, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1001, 2001, b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")),
        (t0 + 0.050, _ipv4_tcp("93.184.216.34", "10.0.0.10", 80, 50001, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 2001, 1047, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello")),
        # 5: UDP DNS query
        (t0 + 0.100, _ipv4_udp("10.0.0.10", "8.8.8.8", 55555, 53, _dns_query("example.com"))),
        # 6: TLS ClientHello with SNI
        (t0 + 0.200, _ipv4_tcp("10.0.0.10", "93.184.216.34", 50002, 443, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 3000, 4000, _tls_client_hello("secure.example.com"))),
        # 7: ICMP ping
        (t0 + 0.300, _ipv4_icmp("10.0.0.10", "8.8.8.8", 8, 0)),
    ]


def write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for ts, raw in packets:
            writer.writepkt(raw, ts=ts)
    return path


def write_pcapng(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    def pad4(b: bytes) -> bytes:
        rem = len(b) % 4
        return b + (b"\x00" * (4 - rem) if rem else b"")

    def block(btype: int, body: bytes) -> bytes:
        total = 12 + len(body)
        return struct.pack("<II", btype, total) + body + struct.pack("<I", total)

    with open(path, "wb") as f:
        # SHB
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        f.write(block(0x0A0D0D0A, shb_body))
        # IDB (Ethernet=1, snaplen=65535)
        idb_body = struct.pack("<HHI", 1, 0, 65535)
        f.write(block(0x00000001, idb_body))
        # EPBs
        for ts, raw in packets:
            ts_us = int(ts * 1_000_000)
            ts_high = (ts_us >> 32) & 0xFFFFFFFF
            ts_low = ts_us & 0xFFFFFFFF
            epb_body = struct.pack("<IIIII", 0, ts_high, ts_low, len(raw), len(raw)) + pad4(raw)
            f.write(block(0x00000006, epb_body))
    return path


@pytest.fixture(scope="session", autouse=True)
def _cleanup_engine():
    yield
    from backend.database import engine
    engine.dispose()
    _TMP_DIR.cleanup()


@pytest.fixture
def sample_pcap(tmp_path: Path) -> Path:
    return write_pcap(tmp_path / "sample.pcap", build_sample_packets())


@pytest.fixture
def sample_pcapng(tmp_path: Path) -> Path:
    return write_pcapng(tmp_path / "sample.pcapng", build_sample_packets())
