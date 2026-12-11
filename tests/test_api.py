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

        # Negative (!) filter in Packets, Sessions, and Conversations
        r_not_tcp = client.get(f"/api/packets?capture_id={cap_id}&filter=!tcp")
        assert r_not_tcp.status_code == 200
        assert r_not_tcp.json()["total"] == 2  # DNS (UDP) + ICMP

        r_sess_not_tcp = client.get(f"/api/sessions?capture_id={cap_id}&q=!tcp")
        assert r_sess_not_tcp.status_code == 200
        assert r_sess_not_tcp.json()["total"] == 2  # DNS + ICMP sessions

        r_conv_not_dns = client.get(f"/api/conversations?capture_id={cap_id}&q=!DNS")
        assert r_conv_not_dns.status_code == 200
        assert r_conv_not_dns.json()["total"] == 1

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

        # Verify timeline bucket start/end ISO strings filter /api/sessions accurately (UTC naive vs aware fix)
        from datetime import datetime, timezone
        tl_sess = client.get(f"/api/timeline?capture_id={cap_id}&metric=sessions&buckets=20").json()
        non_empty = [b for b in tl_sess["buckets"] if b["value"] > 0]
        assert len(non_empty) >= 1
        s_iso = datetime.fromtimestamp(non_empty[0]["start"], tz=timezone.utc).isoformat()
        e_iso = datetime.fromtimestamp(non_empty[-1]["end"], tz=timezone.utc).isoformat()
        brushed = client.get(f"/api/sessions?capture_id={cap_id}&start_time={s_iso.replace('+', '%2B')}&end_time={e_iso.replace('+', '%2B')}").json()
        assert brushed["total"] == 4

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

        # Community ID + Encryption Status on session
        assert http_s["metadata_json"]["community_id"].startswith("1:")
        assert http_s["metadata_json"]["encryption_status"] == "Cleartext"

        # CSV & JSONL exports
        assert client.get(f"/api/packets/export/csv?capture_id={cap_id}").status_code == 200
        assert client.get(f"/api/packets/export/jsonl?capture_id={cap_id}").status_code == 200
        assert client.get(f"/api/sessions/export/csv?capture_id={cap_id}").status_code == 200
        assert client.get(f"/api/sessions/export/jsonl?capture_id={cap_id}").status_code == 200

        # STIX 2.1 export + Webhooks + Suricata EVE log import
        stix = client.get("/api/intel/stix").json()
        assert stix["type"] == "bundle" and len(stix["objects"]) >= 1
        wh = client.post("/api/intel/webhooks", json={"url": "http://127.0.0.1:9999/hook"})
        assert wh.status_code == 201
        assert client.delete(f"/api/intel/webhooks/{wh.json()['id']}").status_code == 204
        eve_line = '{"event_type":"alert","src_ip":"10.1.1.1","dest_ip":"203.0.113.5","src_port":1234,"dest_port":443,"proto":"TCP","alert":{"signature":"Test"}}\n'
        imp = client.post("/api/intel/import-logs", files={"file": ("eve.json", eve_line.encode(), "application/json")})
        assert imp.status_code == 200 and imp.json()["imported_sessions"] == 1

        # Legal Hold blocks delete, Keylog upload, Settings, Health Details
        assert client.post(f"/api/captures/{cap_id}/legal-hold?hold=true").json()["legal_hold"] is True
        assert client.delete(f"/api/captures/{cap_id}").status_code == 409
        assert client.post(f"/api/captures/{cap_id}/legal-hold?hold=false").json()["legal_hold"] is False
        kl = client.post(f"/api/captures/{cap_id}/keylog", files={"file": ("ssl.log", b"CLIENT_RANDOM 00 11\n", "text/plain")})
        assert kl.status_code == 200 and kl.json()["keylog_path"] is not None
        assert client.get("/api/health/details").json()["status"] == "ok"
        assert client.post("/api/settings", json={"carve_http": True, "max_carve_bytes": 1048576, "redact_pii": True}).json()["redact_pii"] is True
        assert client.post("/api/settings", json={"carve_http": True, "max_carve_bytes": 1048576, "redact_pii": False}).status_code == 200


def test_live_capture_command_builders(tmp_path):
    from backend.api.live import LiveCaptureIn, _build_capture_command

    req = LiveCaptureIn(interface="eth0", duration_sec=5, bpf_filter="tcp port 443", snaplen=128)
    dest = tmp_path / "out.pcap"
    tcpdump_cmd = _build_capture_command("/usr/sbin/tcpdump", "tcpdump", req, dest, 5)
    assert tcpdump_cmd == ["/usr/sbin/tcpdump", "-i", "eth0", "-G", "5", "-W", "1", "-w", str(dest), "-s", "128", "tcp", "port", "443"]

    dumpcap_cmd = _build_capture_command("dumpcap", "dumpcap", req, dest, 5)
    assert dumpcap_cmd == ["dumpcap", "-i", "eth0", "-a", "duration:5", "-w", str(dest), "-f", "tcp port 443", "-s", "128"]


def test_remote_sensor_upload_and_script(sample_pcap, tmp_path):
    from sensor.wirechisel_sensor import build_capture_command, compress_file

    cmd = build_capture_command("/usr/sbin/tcpdump", "tcpdump", "eth0", 30, tmp_path / "c.pcap", "not port 8000", 256)
    assert cmd[:6] == ["/usr/sbin/tcpdump", "-i", "eth0", "-G", "30", "-W"]
    assert "not" in cmd and "8000" in cmd

    # Compress sample pcap and upload with sensor_name
    copy_pcap = tmp_path / "sensor_chunk.pcap"
    copy_pcap.write_bytes(sample_pcap.read_bytes())
    gz_path = compress_file(copy_pcap)
    assert gz_path.exists() and gz_path.suffix == ".gz"

    with TestClient(app) as client:
        with open(gz_path, "rb") as f:
            r = client.post("/api/captures?sensor_name=sensor-dmz-01", files={"file": (gz_path.name, f, "application/octet-stream")})
        assert r.status_code == 201
        data = r.json()
        assert data["sensor_name"] == "sensor-dmz-01"
        assert data["packet_count"] == 7


def test_network_map_and_node_persistence(tmp_path):
    import struct
    import dpkt
    from tests.conftest import _ipv4_tcp, write_pcap

    mb_write = struct.pack("!HHHBBHH", 1, 0, 6, 1, 6, 0x0001, 0x00FF)
    pkts = [
        (1700000300.0, _ipv4_tcp("10.0.10.5", "10.0.50.20", 51000, 502, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, mb_write)),
        (1700000301.0, _ipv4_tcp("10.0.10.5", "93.184.216.34", 51001, 443, dpkt.tcp.TH_SYN, 1, 0)),
    ]
    pcap_path = write_pcap(tmp_path / "map_test.pcap", pkts)

    with TestClient(app) as client:
        with open(pcap_path, "rb") as f:
            cap = client.post("/api/captures?sensor_name=ot-sensor", files={"file": ("map_test.pcap", f, "application/octet-stream")}).json()

        nmap = client.get(f"/api/map?capture_id={cap['id']}").json()
        assert len(nmap["zones"]) == 3  # 10.0.10.0/24, 10.0.50.0/24, External / Internet
        nodes_by_ip = {n["ip"]: n for n in nmap["nodes"]}
        assert nodes_by_ip["10.0.50.20"]["role"] == "ics_plc"
        assert nodes_by_ip["10.0.50.20"]["risk"] == "alert"
        assert nodes_by_ip["93.184.216.34"]["role"] == "external"
        assert "ot-sensor" in nodes_by_ip["10.0.10.5"]["sensors"]
        assert len(nmap["edges"]) == 2

        # Save custom label + pinned coords
        saved = client.post("/api/map/node", json={"ip": "10.0.50.20", "custom_label": "PLC-Line-1", "x": 120.5, "y": 240.0, "pinned": True}).json()
        assert saved["custom_label"] == "PLC-Line-1"
        nmap2 = client.get(f"/api/map?capture_id={cap['id']}").json()
        plc = [n for n in nmap2["nodes"] if n["ip"] == "10.0.50.20"][0]
        assert plc["label"] == "PLC-Line-1"
        assert plc["pinned"] is True

        # Save custom subnet/zone label & position
        z_res = client.post("/api/map/zone", json={"zone_id": "10.0.50.0/24", "custom_label": "OT Plant Floor", "x": 50.0, "y": 60.0, "pinned": True})
        assert z_res.status_code == 200 and z_res.json()["custom_label"] == "OT Plant Floor" and z_res.json()["pinned"] is True
        nmap3 = client.get(f"/api/map?capture_id={cap['id']}").json()
        ot_zone = [z for z in nmap3["zones"] if z["id"] == "10.0.50.0/24"][0]
        assert ot_zone["label"] == "OT Plant Floor (10.0.50.0/24)"
        assert ot_zone["x"] == 50.0 and ot_zone["y"] == 60.0

        # Map exports (JSON, GraphML, Mermaid)
        assert client.get(f"/api/map/export?format=json&capture_id={cap['id']}").status_code == 200
        gml = client.get(f"/api/map/export?format=graphml&capture_id={cap['id']}")
        assert gml.status_code == 200 and "<graphml" in gml.text
        mmd = client.get(f"/api/map/export?format=mermaid&capture_id={cap['id']}")
        assert mmd.status_code == 200 and "flowchart LR" in mmd.text

        assert client.delete("/api/map/layout").status_code == 204


def test_diff_cases_hunts_and_sensor_auth(sample_pcap, tmp_path):
    import dpkt
    from backend import config as app_config
    from tests.conftest import _ipv4_tcp, write_pcap

    # Second capture with a new external IP and port 4444
    pkts2 = [
        (1700000400.0, _ipv4_tcp("10.0.0.10", "1.1.1.1", 55000, 4444, dpkt.tcp.TH_SYN, 1, 0)),
    ]
    p2 = write_pcap(tmp_path / "incident.pcap", pkts2)

    with TestClient(app) as client:
        with open(sample_pcap, "rb") as f:
            c1 = client.post("/api/captures", files={"file": ("base.pcap", f, "application/octet-stream")}).json()
        with open(p2, "rb") as f:
            c2 = client.post("/api/captures", files={"file": ("inc.pcap", f, "application/octet-stream")}).json()

        # Baseline Diff
        diff = client.get(f"/api/captures/diff?baseline_id={c1['id']}&target_id={c2['id']}").json()
        assert "1.1.1.1" in diff["new_external_ips"]
        assert 4444 in diff["new_dst_ports"]

        # Cases + MITRE mapping + Report
        case = client.post("/api/cases", json={"title": "MSF Hunt", "severity": "high"}).json()
        sess = client.get(f"/api/sessions?capture_id={c2['id']}").json()["items"][0]
        added = client.post(f"/api/cases/{case['id']}/items", json={"item_type": "session", "item_id": sess["id"], "note": "C2 port"}).json()
        assert "T1219" in added["mitre_technique"]

        rep = client.get(f"/api/cases/{case['id']}/report")
        assert rep.status_code == 200
        assert "# WireChisel Incident Report: MSF Hunt" in rep.text
        assert "T1219" in rep.text

        # Saved Hunts
        h = client.post("/api/hunts", json={"name": "Find MSF", "target": "packets", "query": "tcp.port == 4444"}).json()
        assert len(client.get("/api/hunts?target=packets").json()) >= 1
        assert client.delete(f"/api/hunts/{h['id']}").status_code == 204

        # Sensor API Key enforcement
        prev_key = app_config.SENSOR_API_KEY
        app_config.SENSOR_API_KEY = "secret-sensor-token"
        try:
            with open(sample_pcap, "rb") as f:
                r_unauth = client.post("/api/captures?sensor_name=s1", files={"file": ("s.pcap", f, "application/octet-stream")})
            assert r_unauth.status_code == 401
            with open(sample_pcap, "rb") as f:
                r_ok = client.post("/api/captures?sensor_name=s1", headers={"X-Sensor-Key": "secret-sensor-token"}, files={"file": ("s.pcap", f, "application/octet-stream")})
            assert r_ok.status_code == 201
        finally:
            app_config.SENSOR_API_KEY = prev_key


def test_sensor_deploy_and_heartbeat():
    with TestClient(app) as client:
        sc = client.get("/api/live/sensor/script")
        assert sc.status_code == 200 and "WireChisel Remote Sensor Agent" in sc.text

        sh = client.get("/api/live/sensor/installer?os=linux&server_url=http://10.0.0.5:8000&sensor_name=dmz-1&interface=eth0&interval=15")
        assert sh.status_code == 200 and "systemd" in sh.text and "dmz-1" in sh.text

        ps1 = client.get("/api/live/sensor/installer?os=windows&server_url=http://10.0.0.5:8000&sensor_name=win-1&interface=Ethernet")
        assert ps1.status_code == 200 and "Register-ScheduledTask" in ps1.text and "win-1" in ps1.text

        hb = client.post("/api/live/sensor/heartbeat", json={"sensor_name": "dmz-1", "hostname": "dmz-host", "os_name": "Linux", "interface": "eth0", "tool": "tcpdump", "spool_pending": 0})
        assert hb.status_code == 200
        sensors = client.get("/api/live/sensors").json()
        assert any(s["sensor_name"] == "dmz-1" and s["online"] is True for s in sensors)


def test_case_automation_playbooks_promote_and_enriched_report(tmp_path):
    import struct
    import dpkt
    from tests.conftest import _ipv4_tcp, write_pcap

    mb_write = struct.pack("!HHHBBHH", 1, 0, 6, 1, 6, 0x0001, 0x00FF)
    pkts = [
        (1700000500.0, _ipv4_tcp("10.0.0.10", "10.0.50.20", 51000, 502, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, mb_write)),
        (1700000501.0, _ipv4_tcp("10.0.0.10", "1.1.1.1", 51001, 4444, dpkt.tcp.TH_SYN, 1, 0)),
    ]
    p = write_pcap(tmp_path / "auto_case.pcap", pkts)

    with TestClient(app) as client:
        # Create a custom CaseRule playbook for ics-write
        r_rule = client.post("/api/cases/rules", json={
            "name": "PLC Write Rule",
            "match_tag": "ics-write",
            "severity": "critical",
            "case_title_template": "PLC Write on {dst_ip}",
        })
        assert r_rule.status_code == 201

        # Enable auto_case_on_ingest and upload
        client.post("/api/settings", json={"carve_http": True, "max_carve_bytes": 1048576, "redact_pii": False, "auto_case_on_ingest": True})
        with open(p, "rb") as f:
            cap = client.post("/api/captures", files={"file": ("auto_case.pcap", f, "application/octet-stream")}).json()

        cases = client.get("/api/cases").json()
        titles = [c["title"] for c in cases]
        assert "PLC Write on 10.0.50.20" in titles
        assert f"Auto-Triage: auto_case.pcap (#{cap['id']})" in titles

        # Enriched Markdown report includes Network Topology Mermaid block
        plc_case = [c for c in cases if c["title"] == "PLC Write on 10.0.50.20"][0]
        rep = client.get(f"/api/cases/{plc_case['id']}/report")
        assert rep.status_code == 200
        assert "## Network Topology" in rep.text
        assert "```mermaid" in rep.text

        # Promote Hunt to Case
        prom = client.post("/api/cases/promote-hunt", json={
            "title": "Promoted MSF Hunt",
            "target": "packets",
            "query": "tcp.port == 4444",
            "capture_id": cap["id"],
        })
        assert prom.status_code == 201 and prom.json()["items_added"] == 1

        # Cleanup setting & rule
        client.post("/api/settings", json={"carve_http": True, "max_carve_bytes": 1048576, "redact_pii": False, "auto_case_on_ingest": False})
        assert client.delete(f"/api/cases/rules/{r_rule.json()['id']}").status_code == 204


def test_starter_pack_capture_artifacts_tls_cert_and_auth_rbac(sample_pcap, tmp_path):
    from datetime import datetime, timedelta, timezone
    import struct
    import dpkt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from backend import config as app_config
    from tests.conftest import _ipv4_tcp, write_pcap

    # Generate a self-signed + expired X.509 certificate inside a TLS Certificate handshake packet
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bad.selfsigned")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now - timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    cert_entry = len(der).to_bytes(3, "big") + der
    cert_list = len(cert_entry).to_bytes(3, "big") + cert_entry
    hs = b"\x0b" + len(cert_list).to_bytes(3, "big") + cert_list
    tls_rec = struct.pack("!BHH", 22, 0x0303, len(hs)) + hs
    cert_pkt = _ipv4_tcp("93.184.216.34", "10.0.0.10", 443, 55000, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, tls_rec)
    cert_pcap = write_pcap(tmp_path / "cert.pcap", [(1700000600.0, cert_pkt)])

    with TestClient(app) as client:
        # Starter pack
        sp = client.post("/api/intel/starter-pack").json()
        assert sp["rules_added"] >= 1 and sp["playbooks_added"] >= 1

        # Upload sample_pcap & check global capture artifacts
        with open(sample_pcap, "rb") as f:
            cap = client.post("/api/captures", files={"file": ("arts.pcap", f, "application/octet-stream")}).json()
        arts = client.get(f"/api/captures/{cap['id']}/artifacts").json()
        assert arts["count"] == 1
        assert arts["items"][0]["size"] == 5

        # Upload TLS cert capture & verify self-signed-cert + expired-cert tags
        with open(cert_pcap, "rb") as f:
            c_cert = client.post("/api/captures", files={"file": ("cert.pcap", f, "application/octet-stream")}).json()
        cert_sess = client.get(f"/api/sessions?capture_id={c_cert['id']}").json()["items"][0]
        assert "self-signed-cert" in cert_sess["metadata_json"]["tags"]
        assert "expired-cert" in cert_sess["metadata_json"]["tags"]

        # Compound tag playbook (ics-ot,external-src) + auto_legal_hold
        ext_ot_pcap = write_pcap(tmp_path / "ext_ot.pcap", [(1700000800.0, _ipv4_tcp("1.1.1.1", "10.0.50.20", 53000, 502, dpkt.tcp.TH_SYN, 1, 0))])
        with open(ext_ot_pcap, "rb") as f:
            c_ext_ot = client.post("/api/captures", files={"file": ("ext_ot.pcap", f, "application/octet-stream")}).json()
        triage = client.post(f"/api/cases/auto-triage/{c_ext_ot['id']}").json()
        assert any(c["rule"] == "External Access to OT Asset" for c in triage["cases_created"])
        assert client.get(f"/api/captures/{c_ext_ot['id']}").json()["legal_hold"] is True

        # Auth + RBAC + Audit Log
        assert client.post("/api/auth/setup", json={"username": "admin1", "password": "pw"}).status_code == 201
        prev_auth = app_config.AUTH_ENABLED
        app_config.AUTH_ENABLED = True
        try:
            assert client.get("/api/auth/users").status_code == 401
            tok = client.post("/api/auth/login", json={"username": "admin1", "password": "pw"}).json()["token"]
            assert client.get("/api/auth/users", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
            audit = client.get("/api/auth/audit", headers={"Authorization": f"Bearer {tok}"}).json()
            assert any(a["action"] == "login" for a in audit)
        finally:
            app_config.AUTH_ENABLED = prev_auth


def test_forensics_integrity_magic_creds_strings_and_timeline(tmp_path):
    import base64
    import dpkt
    from tests.conftest import _ipv4_tcp, write_pcap

    b64_auth = base64.b64encode(b"admin:SuperSecret123").decode("ascii")
    http_req = f"GET /download.txt HTTP/1.1\r\nHost: files.evil\r\nAuthorization: Basic {b64_auth}\r\n\r\n".encode("ascii")
    # Disguised PE executable (MZ magic) served with Content-Type: text/plain
    pe_body = b"MZ\x90\x00" + b"http://c2.evil/payload " + b"\x00" * 30
    http_resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(pe_body)}\r\n\r\n".encode("ascii") + pe_body

    pkts = [
        (1700000700.0, _ipv4_tcp("10.0.0.10", "1.1.1.1", 52000, 80, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1, http_req)),
        (1700000701.0, _ipv4_tcp("1.1.1.1", "10.0.0.10", 80, 52000, dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, 1, 1 + len(http_req), http_resp)),
    ]
    p = write_pcap(tmp_path / "forensics.pcap", pkts)

    with TestClient(app) as client:
        with open(p, "rb") as f:
            cap = client.post("/api/captures", files={"file": ("forensics.pcap", f, "application/octet-stream")}).json()
        assert len(cap["file_sha256"]) == 64

        # Chain of custody verify
        ver = client.get(f"/api/captures/{cap['id']}/verify").json()
        assert ver["verified"] is True

        sess = client.get(f"/api/sessions?capture_id={cap['id']}").json()["items"][0]
        assert "cleartext-creds" in sess["metadata_json"]["tags"]

        # Magic-byte mismatch + entropy on carved artifact
        arts = client.get(f"/api/sessions/{sess['id']}/artifacts").json()
        assert arts["count"] == 1
        assert arts["items"][0]["magic_type"] == "PE/EXE"
        assert arts["items"][0]["magic_mismatch"] is True
        assert arts["items"][0]["entropy"] > 0

        # Strings & Credentials endpoints
        strs = client.get(f"/api/sessions/{sess['id']}/strings").json()
        assert "http://c2.evil/payload" in strs["urls"]

        creds = client.get(f"/api/sessions/{sess['id']}/credentials").json()
        assert creds["count"] == 1
        assert "admin:SuperSecret123" in creds["findings"][0]["value"]

        # Case Forensic Timeline + Chain of Custody in report
        case = client.post("/api/cases", json={"title": "Forensic Case", "severity": "high"}).json()
        client.post(f"/api/cases/{case['id']}/items", json={"item_type": "session", "item_id": sess["id"]})
        tl = client.get(f"/api/cases/{case['id']}/timeline").json()
        assert tl["count"] == 1
        rep = client.get(f"/api/cases/{case['id']}/report").text
        assert "## Chain of Custody" in rep
        assert "## Forensic Timeline" in rep
        assert cap["file_sha256"] in rep

        # Threat-Intel Feed Sync (mocked httpx.get)
        from unittest.mock import MagicMock, patch
        mock_resp = MagicMock()
        mock_resp.json.return_value = [{"ip_address": "198.51.100.77", "malware": "Dridex"}]
        mock_resp.raise_for_status = MagicMock()
        with patch("backend.api.intel.httpx.get", return_value=mock_resp):
            sync_res = client.post("/api/intel/sync-feeds?feed=feodo")
            assert sync_res.status_code == 200 and sync_res.json()["iocs_added"] == 1


def test_websocket_http2_frames_and_ws_events():
    import struct
    from backend.api.sessions import _parse_http2_frames, _parse_websocket_frames

    # Masked RFC 6455 Text frame ("hello")
    mask = b"\x12\x34\x56\x78"
    msg = b"hello"
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(msg))
    ws_raw = bytes([0x81, 0x80 | len(msg)]) + mask + masked
    ws_frames = _parse_websocket_frames(ws_raw, "client")
    assert len(ws_frames) == 1 and ws_frames[0]["opcode"] == "Text" and ws_frames[0]["text"] == "hello"

    # HTTP/2 preface + 9-byte SETTINGS frame header
    h2_raw = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + (0).to_bytes(3, "big") + struct.pack("!BBI", 0x04, 0x00, 0)
    h2_frames = _parse_http2_frames(h2_raw, "client")
    assert len(h2_frames) == 1 and h2_frames[0]["type"] == "SETTINGS"

    with TestClient(app) as client:
        with client.websocket_connect("/ws/events") as ws:
            assert ws is not None
