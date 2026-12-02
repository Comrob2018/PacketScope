import io
import struct
from typing import Iterable

from backend.ingest.reader import read_raw_packet
from backend.models import Packet


def build_pcap_bytes(packets: Iterable[Packet], file_paths: dict[int, str], linktype: int = 1) -> bytes:
    buf = io.BytesIO()
    # Standard PCAP global header (little-endian microsecond)
    buf.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
    for pkt in packets:
        fpath = file_paths.get(pkt.capture_id)
        if not fpath:
            continue
        raw = read_raw_packet(fpath, pkt.raw_offset, pkt.raw_length)
        epoch = pkt.timestamp.timestamp()
        ts_sec = int(epoch)
        ts_usec = int((epoch - ts_sec) * 1_000_000)
        buf.write(struct.pack("<IIII", ts_sec, ts_usec, len(raw), len(raw)))
        buf.write(raw)
    return buf.getvalue()
