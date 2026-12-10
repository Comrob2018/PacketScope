from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
import struct
from typing import Iterator, Optional


PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),   # little-endian microsecond
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),   # big-endian microsecond
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # little-endian nanosecond
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # big-endian nanosecond
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


@dataclass
class RawPacketRecord:
    capture_index: int
    timestamp: datetime
    raw_bytes: bytes
    raw_offset: int
    raw_length: int
    linktype: int = 1
    interface_name: Optional[str] = None


def _open_capture_file(path: str):
    if path.lower().endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")


def detect_format(path: str) -> str:
    with _open_capture_file(path) as f:
        magic = f.read(4)
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    raise ValueError(f"Unsupported capture file format (magic={magic.hex()})")


def read_raw_packet(file_path: str, raw_offset: int, raw_length: int) -> bytes:
    with _open_capture_file(file_path) as f:
        f.seek(raw_offset)
        return f.read(raw_length)


def _iter_pcap(path: str) -> Iterator[RawPacketRecord]:
    with _open_capture_file(path) as f:
        header = f.read(24)
        if len(header) < 24:
            raise ValueError("Truncated PCAP global header")
        magic = header[:4]
        endian, ts_div = PCAP_MAGICS[magic]
        _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, linktype = struct.unpack(
            f"{endian}HHiIII", header[4:24]
        )
        rec_struct = struct.Struct(f"{endian}IIII")
        index = 0
        while True:
            rec_hdr = f.read(16)
            if not rec_hdr:
                break
            if len(rec_hdr) < 16:
                break
            ts_sec, ts_sub, incl_len, _orig_len = rec_struct.unpack(rec_hdr)
            raw_offset = f.tell()
            raw_bytes = f.read(incl_len)
            if len(raw_bytes) < incl_len:
                break
            ts = datetime.fromtimestamp(ts_sec + (ts_sub / ts_div), tz=timezone.utc)
            yield RawPacketRecord(
                capture_index=index,
                timestamp=ts,
                raw_bytes=raw_bytes,
                raw_offset=raw_offset,
                raw_length=incl_len,
                linktype=linktype,
                interface_name=None,
            )
            index += 1


def _parse_pcapng_options(data: bytes, endian: str) -> dict[int, bytes]:
    opts: dict[int, bytes] = {}
    pos = 0
    while pos + 4 <= len(data):
        opt_code, opt_len = struct.unpack(f"{endian}HH", data[pos : pos + 4])
        pos += 4
        if opt_code == 0:  # opt_endofopt
            break
        val = data[pos : pos + opt_len]
        opts[opt_code] = val
        padded = (opt_len + 3) & ~3
        pos += padded
    return opts


def _iter_pcapng(path: str) -> Iterator[RawPacketRecord]:
    interfaces: list[tuple[int, float, Optional[str]]] = []
    endian = "<"
    index = 0

    with _open_capture_file(path) as f:
        while True:
            blk_hdr = f.read(8)
            if len(blk_hdr) < 8:
                break
            blk_type_bytes = blk_hdr[:4]
            if blk_type_bytes == PCAPNG_MAGIC:
                # Peek byte-order magic in SHB body (at offset +8..+12 from block start)
                shb_peek = f.read(4)
                if len(shb_peek) < 4:
                    break
                if shb_peek == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif shb_peek == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                blk_len = struct.unpack(f"{endian}I", blk_hdr[4:8])[0]
                remaining = blk_len - 12
                if remaining > 0:
                    f.read(remaining)
                interfaces = []
                continue

            blk_type, blk_len = struct.unpack(f"{endian}II", blk_hdr)
            if blk_len < 12:
                break
            body_start = f.tell()
            body_len = blk_len - 12
            body = f.read(body_len)
            _trailing_len = f.read(4)
            if len(body) < body_len:
                break

            if blk_type == 0x00000001:  # Interface Description Block
                if len(body) >= 8:
                    linktype, _res, _snaplen = struct.unpack(f"{endian}HHI", body[:8])
                    opts = _parse_pcapng_options(body[8:], endian)
                    if_name = None
                    if 2 in opts:
                        if_name = opts[2].decode("utf-8", errors="replace").rstrip("\x00")
                    ts_resol = 1e-6
                    if 9 in opts and len(opts[9]) >= 1:
                        val = opts[9][0]
                        if val & 0x80:
                            ts_resol = 2.0 ** (-(val & 0x7F))
                        else:
                            ts_resol = 10.0 ** (-val)
                    interfaces.append((linktype, ts_resol, if_name))

            elif blk_type == 0x00000006:  # Enhanced Packet Block
                if len(body) >= 20:
                    if_id, ts_high, ts_low, cap_len, _orig_len = struct.unpack(
                        f"{endian}IIIII", body[:20]
                    )
                    raw_offset = body_start + 20
                    raw_bytes = body[20 : 20 + cap_len]
                    linktype, ts_resol, if_name = (
                        interfaces[if_id] if if_id < len(interfaces) else (1, 1e-6, None)
                    )
                    ts_raw = (ts_high << 32) | ts_low
                    ts = datetime.fromtimestamp(ts_raw * ts_resol, tz=timezone.utc)
                    yield RawPacketRecord(
                        capture_index=index,
                        timestamp=ts,
                        raw_bytes=raw_bytes,
                        raw_offset=raw_offset,
                        raw_length=len(raw_bytes),
                        linktype=linktype,
                        interface_name=if_name,
                    )
                    index += 1

            elif blk_type == 0x00000003:  # Simple Packet Block
                if len(body) >= 4:
                    orig_len = struct.unpack(f"{endian}I", body[:4])[0]
                    raw_offset = body_start + 4
                    raw_bytes = body[4 : 4 + orig_len]
                    linktype, _ts_resol, if_name = (
                        interfaces[0] if interfaces else (1, 1e-6, None)
                    )
                    ts = datetime.fromtimestamp(0, tz=timezone.utc)
                    yield RawPacketRecord(
                        capture_index=index,
                        timestamp=ts,
                        raw_bytes=raw_bytes,
                        raw_offset=raw_offset,
                        raw_length=len(raw_bytes),
                        linktype=linktype,
                        interface_name=if_name,
                    )
                    index += 1


def iter_capture_packets(path: str) -> tuple[str, Iterator[RawPacketRecord]]:
    fmt = detect_format(path)
    if fmt == "pcap":
        return fmt, _iter_pcap(path)
    return fmt, _iter_pcapng(path)
