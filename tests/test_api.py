from fastapi.testclient import TestClient
from backend.main import app


def test_full_api_workflow(sample_pcap, sample_pcapng):
    with TestClient(app) as client:
        # Health
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        # Upload PCAP
        with open(sample_pcap, "rb") as f:
            r = client.post("/api/captures", files={"file": ("sample.pcap", f, "application/octet-stream")})
        assert r.status_code == 201
        cap = r.json()
        assert cap["packet_count"] == 7
        assert cap["session_count"] == 4
        assert cap["file_format"] == "pcap"
        cap_id = cap["id"]

        # Upload PCAP-NG
        with open(sample_pcapng, "rb") as f:
            r = client.post("/api/captures", files={"file": ("sample.pcapng", f, "application/octet-stream")})
        assert r.status_code == 201
        capng = r.json()
        assert capng["packet_count"] == 7
        assert capng["file_format"] == "pcapng"

        # Search packets with display filters
        r = client.get(f"/api/packets?capture_id={cap_id}&filter=http")
        assert r.status_code == 200
        assert r.json()["total"] == 2

        r = client.get(f'/api/packets?capture_id={cap_id}&filter=dns.qry.name contains "example"')
        assert r.status_code == 200
        assert r.json()["total"] == 1

        r = client.get(f'/api/packets?capture_id={cap_id}&filter=tls.sni == "secure.example.com"')
        assert r.status_code == 200
        assert r.json()["total"] == 1

        r = client.get(f"/api/packets?capture_id={cap_id}&filter=tcp.flags.syn == 1")
        assert r.status_code == 200
        assert r.json()["total"] == 2

        # Invalid filter returns 400
        r = client.get(f"/api/packets?capture_id={cap_id}&filter=bad.field == 1")
        assert r.status_code == 400

        # Packet detail with layers and hex dump
        pkt_id = r = client.get(f"/api/packets?capture_id={cap_id}").json()["items"][2]["id"]
        detail = client.get(f"/api/packets/{pkt_id}").json()
        assert len(detail["layers"]) >= 4
        assert len(detail["hex_dump"]) > 0
        assert "GET /index.html" in detail["info"]

        # Sessions search & payload reconstruction
        sessions = client.get(f"/api/sessions?capture_id={cap_id}&q=example.com").json()
        assert sessions["total"] >= 2

        http_sess = client.get(f"/api/sessions?capture_id={cap_id}&service=HTTP").json()["items"][0]
        assert http_sess["tcp_state"] == "ESTABLISHED"
        payload = client.get(f"/api/sessions/{http_sess['id']}/payload").json()
        assert len(payload["chunks"]) == 2
        assert "GET /index.html" in payload["chunks"][0]["text"]
        assert "200 OK" in payload["chunks"][1]["text"]

        # Stats
        stats = client.get(f"/api/captures/{cap_id}/stats").json()
        assert stats["packet_count"] == 7
        assert stats["session_count"] == 4
        assert len(stats["timeline"]) > 0

        # Arkime Timeline endpoint (sessions, packets, bytes)
        for metric, expected_total in [("sessions", 4), ("packets", 7)]:
            tl = client.get(f"/api/timeline?capture_id={cap_id}&metric={metric}&buckets=20")
            assert tl.status_code == 200
            tl_data = tl.json()
            assert tl_data["total"] == expected_total
            assert len(tl_data["buckets"]) == 20
            assert sum(b["value"] for b in tl_data["buckets"]) == expected_total

        tl_bytes = client.get(f"/api/timeline?capture_id={cap_id}&metric=bytes&buckets=20")
        assert tl_bytes.status_code == 200
        assert tl_bytes.json()["total"] > 0

        # Conversations aggregation (7 packets: 5 between 10.0.0.10 <-> 93.184.216.34 across HTTP+TLS, 2 between 10.0.0.10 <-> 8.8.8.8 across DNS+ICMP)
        convs = client.get(f"/api/conversations?capture_id={cap_id}").json()
        assert convs["total"] == 2
        top_conv = convs["items"][0]
        assert top_conv["session_count"] == 2
        assert top_conv["packet_count"] == 5
        assert top_conv["a_to_b_packets"] + top_conv["b_to_a_packets"] == 5

        # Auto-tagging + JA3 on sessions
        assert "cleartext-http" in http_sess["metadata_json"]["tags"]
        assert "external-dst" in http_sess["metadata_json"]["tags"]
        tls_sess = client.get(f"/api/sessions?capture_id={cap_id}&service=TLS").json()["items"][0]
        assert len(tls_sess["metadata_json"]["tls_ja3"]) == 1

        # HTTP file carving + SHA256/MD5 + download
        arts = client.get(f"/api/sessions/{http_sess['id']}/artifacts").json()
        assert arts["count"] == 1
        assert arts["items"][0]["size"] == 5
        assert len(arts["items"][0]["sha256"]) == 64
        dl = client.get(f"/api/sessions/{http_sess['id']}/artifacts/0/download")
        assert dl.status_code == 200
        assert dl.content == b"hello"

        # SPIView aggregation
        spi = client.get(f"/api/spiview?capture_id={cap_id}").json()
        assert spi["session_count"] == 4
        assert "service" in spi["fields"]
        assert "tags" in spi["fields"]
        assert "tls_ja3" in spi["fields"]

        # Advanced display filters (CIDR, in set, regex, relative time)
        r = client.get(f"/api/packets?capture_id={cap_id}&filter=ip.addr == 10.0.0.0/24")
        assert r.status_code == 200 and r.json()["total"] == 7

        r = client.get(f"/api/packets?capture_id={cap_id}&filter=tcp.port in {{80, 443}}")
        assert r.status_code == 200 and r.json()["total"] == 5

        r = client.get(f'/api/packets?capture_id={cap_id}&filter=dns.qry.name matches "example\\.com$"')
        assert r.status_code == 200 and r.json()["total"] == 1

        r = client.get(f"/api/packets?capture_id={cap_id}&filter=frame.time_relative > 0.05")
        assert r.status_code == 200 and r.json()["total"] == 3

        # Export PCAP endpoints
        exp = client.get(f"/api/packets/export?capture_id={cap_id}&filter=http")
        assert exp.status_code == 200
        assert exp.content[:4] == b"\xd4\xc3\xb2\xa1"

        sess_exp = client.get(f"/api/sessions/{http_sess['id']}/pcap")
        assert sess_exp.status_code == 200
        assert sess_exp.content[:4] == b"\xd4\xc3\xb2\xa1"

        # Background ingestion upload
        with open(sample_pcap, "rb") as f:
            bg = client.post("/api/captures?auto_ingest=true&background=true", files={"file": ("bg.pcap", f, "application/octet-stream")})
        assert bg.status_code == 201
        bg_cap = client.get(f"/api/captures/{bg.json()['id']}").json()
        assert bg_cap["status"] in ("ingesting", "completed")

        # Delete capture
        r = client.delete(f"/api/captures/{cap_id}")
        assert r.status_code == 204


def test_tcp_sequence_reassembly_unit():
    from backend.api.sessions import _reassemble_tcp_direction

    segs = [
        {"capture_index": 1, "seq": 105, "payload": b"WORLD"},
        {"capture_index": 2, "seq": 100, "payload": b"HELLO"},
        {"capture_index": 3, "seq": 100, "payload": b"HELLO"},  # duplicate retransmission
    ]
    ordered, retx, gaps = _reassemble_tcp_direction(segs)
    assert [s["payload"] for s in ordered] == [b"HELLO", b"WORLD"]
    assert retx == 1
    assert gaps == 0


def test_ics_ot_and_metasploit_port_tagging(tmp_path):
    import dpkt
    from tests.conftest import _ipv4_tcp, write_pcap

    pkts = [
        (1700000100.0, _ipv4_tcp("10.0.0.5", "10.0.0.50", 51000, 502, dpkt.tcp.TH_SYN, 1, 0)),
        (1700000101.0, _ipv4_tcp("10.0.0.50", "198.51.100.10", 51001, 4444, dpkt.tcp.TH_SYN, 1, 0)),
    ]
    pcap_path = write_pcap(tmp_path / "ics_msf.pcap", pkts)
    with TestClient(app) as client:
        with open(pcap_path, "rb") as f:
            cap = client.post("/api/captures", files={"file": ("ics_msf.pcap", f, "application/octet-stream")}).json()
        sessions = client.get(f"/api/sessions?capture_id={cap['id']}").json()["items"]
        by_port = {s["dst_port"]: s for s in sessions}
        assert by_port[502]["service"] == "MODBUS"
        assert "ics-ot" in by_port[502]["metadata_json"]["tags"]
        assert by_port[4444]["service"] == "METASPLOIT"
        assert "metasploit-port" in by_port[4444]["metadata_json"]["tags"]


def test_beaconing_intel_notes_spigraph_and_watch(tmp_path):
    import struct
    import dpkt
    from tests.conftest import _ipv4_tcp, write_pcap

    # 4 regular-interval sessions (every 2.0s) to trigger beaconing-suspect + Modbus write
    mb_write = struct.pack("!HHHBBHH", 1, 0, 6, 1, 6, 0x0001, 0x00FF)
    pkts = [
        (1700000200.0, _ipv4_tcp("10.0.0.20", "198.51.100.55", 40001, 80, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, b"GET /beacon HTTP/1.1\r\nHost: c2.bad\r\n\r\n")),
        (1700000202.0, _ipv4_tcp("10.0.0.20", "198.51.100.55", 40002, 80, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, b"GET /beacon HTTP/1.1\r\nHost: c2.bad\r\n\r\n")),
        (1700000204.0, _ipv4_tcp("10.0.0.20", "198.51.100.55", 40003, 80, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, b"GET /beacon HTTP/1.1\r\nHost: c2.bad\r\n\r\n")),
        (1700000206.0, _ipv4_tcp("10.0.0.20", "198.51.100.55", 40004, 80, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, b"GET /beacon HTTP/1.1\r\nHost: c2.bad\r\n\r\n")),
        (1700000207.0, _ipv4_tcp("10.0.0.20", "10.0.0.50", 40005, 502, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, mb_write)),
    ]
    pcap_path = write_pcap(tmp_path / "beacon_ics.pcap", pkts)

    with TestClient(app) as client:
        # Add IOC + Signature Rule
        r_ioc = client.post("/api/intel/iocs", json={"ioc_type": "domain", "value": "c2.bad", "label": "c2"})
        assert r_ioc.status_code == 201
        r_rule = client.post("/api/intel/rules", json={"name": "beacon_uri", "pattern": "/beacon", "pattern_type": "contains"})
        assert r_rule.status_code == 201

        with open(pcap_path, "rb") as f:
            cap = client.post("/api/captures", files={"file": ("beacon_ics.pcap", f, "application/octet-stream")}).json()
        cap_id = cap["id"]

        sessions = client.get(f"/api/sessions?capture_id={cap_id}").json()["items"]
        http_s = [s for s in sessions if s["dst_port"] == 80][0]
        mb_s = [s for s in sessions if s["dst_port"] == 502][0]

        assert "beaconing-suspect" in http_s["metadata_json"]["tags"]
        assert "ioc-match" in http_s["metadata_json"]["tags"]
        assert "ics-write" in mb_s["metadata_json"]["tags"]

        # Scan signature rules
        scan = client.post(f"/api/intel/scan/{cap_id}").json()
        assert scan["matched_sessions"] == 4

        # SPIGraph
        sg = client.get(f"/api/spiview/graph?capture_id={cap_id}&field=service").json()
        assert len(sg["series"]) >= 2

        # Analyst Note & Bookmark
        n = client.post("/api/notes", json={"target_type": "session", "target_id": http_s["id"], "note": "C2 beacon", "bookmarked": True})
        assert n.status_code == 201
        notes = client.get(f"/api/notes?target_type=session&target_id={http_s['id']}").json()
        assert notes[0]["bookmarked"] is True
        assert notes[0]["note"] == "C2 beacon"

        # Watch folder & Live interfaces
        assert client.get("/api/live/watch").status_code == 200
        assert client.get("/api/live/interfaces").status_code == 200
