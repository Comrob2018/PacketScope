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
    assert d5["metadata_json"]["tls_ja4"].startswith("t12d") and d5["metadata_json"]["tls_ja4"].count("_") == 2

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


def test_vlan_vxlan_community_id_and_extra_dissectors():
    import socket
    import struct
    import dpkt
    from backend.ingest.decoder import compute_community_id
    from tests.conftest import _ipv4_tcp, _ipv4_udp

    # Community ID v1 format
    cid = compute_community_id("10.0.0.1", 50000, "93.184.216.34", 80, "TCP")
    assert cid is not None and cid.startswith("1:")

    # 802.1Q VLAN wrapping IPv4/TCP
    inner_tcp = _ipv4_tcp("10.0.0.1", "10.0.0.2", 1234, 21, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, b"USER alice\r\n")
    vlan_pkt = inner_tcp[:12] + struct.pack("!HH", 0x8100, 100) + inner_tcp[12:]
    d_vlan = decode_packet(vlan_pkt)
    assert d_vlan["metadata_json"]["vlan_ids"] == [100]
    assert d_vlan["protocol"] == "FTP"
    assert d_vlan["metadata_json"]["ftp_command"] == "USER alice"

    # VXLAN wrapping inner Ethernet/IPv4/UDP
    inner_frame = _ipv4_udp("192.168.10.1", "192.168.10.2", 5000, 5001, b"hello-vxlan")
    vxlan_hdr = struct.pack("!II", 0x08000000, 42 << 8)
    outer_vxlan = _ipv4_udp("172.16.0.1", "172.16.0.2", 40000, 4789, vxlan_hdr + inner_frame)
    d_vx = decode_packet(outer_vxlan)
    assert d_vx["metadata_json"]["tunnel_type"] == "VXLAN"
    assert d_vx["metadata_json"]["vxlan_vni"] == 42
    assert d_vx["src_ip"] == "192.168.10.1"
    assert d_vx["dst_ip"] == "192.168.10.2"

    # QUIC Initial packet
    quic_pkt = _ipv4_udp("10.0.0.1", "8.8.8.8", 55000, 443, b"\xc3\x00\x00\x00\x01\x04\xaa\xbb\xcc\xdd\x02\x11\x22")
    d_q = decode_packet(quic_pkt)
    assert d_q["protocol"] == "QUIC"
    assert d_q["encryption_status"] == "Encrypted (Metadata Only)"

    # OUI lookup + DHCP Option 12 hostname
    from backend.ingest.oui import lookup_oui
    assert lookup_oui("00:0e:8c:11:22:33") == "Siemens"
    dhcp_body = bytearray(240)
    dhcp_body[0] = 1
    dhcp_body[236:240] = b"\x63\x82\x53\x63"
    dhcp_opts = bytes([53, 1, 1, 12, 7]) + b"plc-001" + bytes([255])
    d_dhcp = decode_packet(_ipv4_udp("0.0.0.0", "255.255.255.255", 68, 67, bytes(dhcp_body) + dhcp_opts))
    assert d_dhcp["protocol"] == "DHCP"
    assert d_dhcp["metadata_json"]["dhcp_hostname"] == "plc-001"


def test_geoip_and_ipv4_fragment_reassembly():
    import socket
    import dpkt
    from backend.ingest.geoip import lookup_geoip
    from backend.ingest.decoder import IPv4FragmentReassembler

    assert lookup_geoip("8.8.8.8")["asn"] == "AS15169"
    assert lookup_geoip("10.0.0.5") is None

    # Build a TCP segment split across two 8-byte-aligned IPv4 fragments
    tcp_bytes = bytes(dpkt.tcp.TCP(sport=44444, dport=80, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, seq=1, ack=1, data=b"GET /frag HTTP/1.1\r\nHost: x\r\n\r\n"))
    split_at = 24  # multiple of 8
    ip1 = dpkt.ip.IP(src=socket.inet_aton("10.0.0.1"), dst=socket.inet_aton("8.8.8.8"), p=dpkt.ip.IP_PROTO_TCP, id=0x1234, mf=1, offset=0, data=tcp_bytes[:split_at])
    ip2 = dpkt.ip.IP(src=socket.inet_aton("10.0.0.1"), dst=socket.inet_aton("8.8.8.8"), p=dpkt.ip.IP_PROTO_TCP, id=0x1234, mf=0, offset=split_at // 8, data=tcp_bytes[split_at:])

    reasm = IPv4FragmentReassembler()
    assert reasm.feed(bytes(ip1), linktype=101) is None
    res = reasm.feed(bytes(ip2), linktype=101)
    assert res is not None
    assert res["protocol"] == "HTTP"
    assert res["metadata_json"]["ip_reassembled"] is True
    assert res["metadata_json"]["http_uri"] == "/frag"
