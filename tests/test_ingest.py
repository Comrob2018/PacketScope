from backend.ingest.reader import iter_capture_packets, read_raw_packet
from backend.ingest.decoder import decode_packet, decode_packet_layers, format_hex_dump


def test_read_pcap_and_raw_offsets(sample_pcap):
    fmt, it = iter_capture_packets(str(sample_pcap))
    assert fmt == "pcap"
    records = list(it)
    assert len(records) == 7
    for rec in records:
        fetched = read_raw_packet(str(sample_pcap), rec.raw_offset, rec.raw_length)
        assert fetched == rec.raw_bytes


def test_read_pcapng_and_raw_offsets(sample_pcapng):
    fmt, it = iter_capture_packets(str(sample_pcapng))
    assert fmt == "pcapng"
    records = list(it)
    assert len(records) == 7
    for rec in records:
        fetched = read_raw_packet(str(sample_pcapng), rec.raw_offset, rec.raw_length)
        assert fetched == rec.raw_bytes


def test_decode_protocols(sample_pcap):
    _, it = iter_capture_packets(str(sample_pcap))
    records = list(it)

    d0 = decode_packet(records[0].raw_bytes)
    assert d0["protocol"] == "TCP"
    assert d0["tcp_flags"] == "SYN"
    assert d0["src_ip"] == "10.0.0.10"
    assert d0["dst_port"] == 80

    d2 = decode_packet(records[2].raw_bytes)
    assert d2["protocol"] == "HTTP"
    assert d2["metadata_json"]["http_method"] == "GET"
    assert d2["metadata_json"]["http_host"] == "example.com"

    d4 = decode_packet(records[4].raw_bytes)
    assert d4["protocol"] == "DNS"
    assert d4["metadata_json"]["dns_qry_name"] == "example.com"

    d5 = decode_packet(records[5].raw_bytes)
    assert d5["protocol"] == "TLS"
    assert d5["metadata_json"]["tls_sni"] == "secure.example.com"
    assert len(d5["metadata_json"]["tls_ja3"]) == 32

    d6 = decode_packet(records[6].raw_bytes)
    assert d6["protocol"] == "ICMP"

    layers = decode_packet_layers(records[2].raw_bytes, 2, records[2].timestamp)
    layer_names = [l["name"] for l in layers]
    assert "Frame" in layer_names
    assert "Ethernet II" in layer_names
    assert "Internet Protocol Version 4" in layer_names
    assert "Transmission Control Protocol" in layer_names
    assert "Hypertext Transfer Protocol" in layer_names
    for layer in layers:
        assert "offset" in layer and "length" in layer
        for field in layer["fields"]:
            assert "offset" in field and "length" in field

    hex_lines = format_hex_dump(records[0].raw_bytes)
    assert len(hex_lines) > 0
    assert hex_lines[0]["offset"] == "0000"


def test_ssh_and_ntp_decoders():
    from datetime import datetime, timezone
    from tests.conftest import _ipv4_tcp, _ipv4_udp
    import dpkt

    ssh_pkt = _ipv4_tcp("10.0.0.2", "10.0.0.3", 55000, 22, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, b"SSH-2.0-OpenSSH_9.0\r\n")
    d_ssh = decode_packet(ssh_pkt)
    assert d_ssh["protocol"] == "SSH"
    assert d_ssh["metadata_json"]["ssh_banner"] == "SSH-2.0-OpenSSH_9.0"

    ntp_payload = bytes([0x23]) + b"\x00" * 47  # v4 Client
    ntp_pkt = _ipv4_udp("10.0.0.2", "10.0.0.3", 55001, 123, ntp_payload)
    d_ntp = decode_packet(ntp_pkt)
    assert d_ntp["protocol"] == "NTP"
    assert d_ntp["metadata_json"]["ntp_version"] == 4
    assert d_ntp["metadata_json"]["ntp_mode"] == "Client"


def test_ics_ot_deep_dissectors():
    import struct
    import dpkt
    from tests.conftest import _ipv4_tcp, _ipv4_udp

    # Modbus/TCP Write Single Register (func=6)
    mb_payload = struct.pack("!HHHBBHH", 1, 0, 6, 1, 6, 0x0010, 0x1234)
    d_mb = decode_packet(_ipv4_tcp("10.0.0.5", "10.0.0.50", 51000, 502, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, mb_payload))
    assert d_mb["protocol"] == "MODBUS"
    assert d_mb["metadata_json"]["modbus_func_name"] == "Write Single Register"
    assert d_mb["metadata_json"]["ics_write"] is True

    # BACnet/IP Original-Unicast-NPDU
    bac_payload = struct.pack("!BBH", 0x81, 0x0A, 12) + b"\x01\x00" * 4
    d_bac = decode_packet(_ipv4_udp("10.0.0.5", "10.0.0.51", 47808, 47808, bac_payload))
    assert d_bac["protocol"] == "BACNET"
    assert d_bac["metadata_json"]["bacnet_bvlc_func"] == "Original-Unicast-NPDU"
