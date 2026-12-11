import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import socket
import struct
from typing import Any, Optional
import dpkt
from cryptography import x509

from backend.ingest.plugins import run_dissector_plugins


HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")

DNS_QTYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

TLS_HANDSHAKE_TYPES = {
    1: "Client Hello",
    2: "Server Hello",
    11: "Certificate",
    12: "Server Key Exchange",
    14: "Server Hello Done",
    16: "Client Key Exchange",
    20: "Finished",
}

TLS_CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
}

NTP_MODES = {
    1: "Symmetric Active",
    2: "Symmetric Passive",
    3: "Client",
    4: "Server",
    5: "Broadcast",
}

DHCP_MSG_TYPES = {
    1: "Discover",
    2: "Offer",
    3: "Request",
    4: "Decline",
    5: "ACK",
    6: "NAK",
    7: "Release",
    8: "Inform",
}

MODBUS_FUNCTIONS = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    22: "Mask Write Register",
    23: "Read/Write Multiple Registers",
}
MODBUS_WRITE_FUNCS = {5, 6, 15, 16, 22, 23}

S7_ROSCTR = {1: "Job", 2: "Ack", 3: "Ack_Data", 7: "Userdata"}
S7_FUNCS = {0x00: "CPU Services", 0x04: "Read Var", 0x05: "Write Var", 0xF0: "Setup Communication"}

BACNET_BVLC_FUNCS = {
    0x00: "BVLC-Result",
    0x04: "Forwarded-NPDU",
    0x0A: "Original-Unicast-NPDU",
    0x0B: "Original-Broadcast-NPDU",
}


def mac_to_str(mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def ip_to_str(addr: bytes) -> str:
    if len(addr) == 4:
        return socket.inet_ntop(socket.AF_INET, addr)
    if len(addr) == 16:
        return socket.inet_ntop(socket.AF_INET6, addr)
    return addr.hex()


def compute_flow_id(
    src_ip: Optional[str],
    src_port: Optional[int],
    dst_ip: Optional[str],
    dst_port: Optional[int],
    protocol: str,
) -> str:
    ep_a = (src_ip or "", src_port or 0)
    ep_b = (dst_ip or "", dst_port or 0)
    ordered = sorted([ep_a, ep_b])
    return f"{ordered[0][0]}:{ordered[0][1]}-{ordered[1][0]}:{ordered[1][1]}-{protocol}"


def compute_community_id(
    src_ip: Optional[str],
    src_port: Optional[int],
    dst_ip: Optional[str],
    dst_port: Optional[int],
    protocol: str,
    seed: int = 0,
) -> Optional[str]:
    if not src_ip or not dst_ip:
        return None
    proto_map = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "SCTP": 132}
    proto_num = proto_map.get(protocol.upper())
    if proto_num is None:
        return None
    try:
        a_bytes = ipaddress.ip_address(src_ip).packed
        b_bytes = ipaddress.ip_address(dst_ip).packed
    except ValueError:
        return None

    p_a = src_port or 0
    p_b = dst_port or 0
    if (a_bytes, p_a) <= (b_bytes, p_b):
        ep1, ep2, port1, port2 = a_bytes, b_bytes, p_a, p_b
    else:
        ep1, ep2, port1, port2 = b_bytes, a_bytes, p_b, p_a

    h = hashlib.sha1()
    h.update(struct.pack("!H", seed))
    h.update(ep1)
    h.update(ep2)
    h.update(struct.pack("!BB", proto_num, 0))
    if proto_num in (6, 17, 132):
        h.update(struct.pack("!HH", port1, port2))
    return "1:" + base64.b64encode(h.digest()).decode("ascii")


def format_tcp_flags(flags: int) -> str:
    names = []
    if flags & dpkt.tcp.TH_FIN:
        names.append("FIN")
    if flags & dpkt.tcp.TH_SYN:
        names.append("SYN")
    if flags & dpkt.tcp.TH_RST:
        names.append("RST")
    if flags & dpkt.tcp.TH_PUSH:
        names.append("PSH")
    if flags & dpkt.tcp.TH_ACK:
        names.append("ACK")
    if flags & dpkt.tcp.TH_URG:
        names.append("URG")
    if flags & dpkt.tcp.TH_ECE:
        names.append("ECE")
    if flags & dpkt.tcp.TH_CWR:
        names.append("CWR")
    return ",".join(names)


TLS_GREASE = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


def classify_ip(ip_str: Optional[str]) -> str:
    if not ip_str:
        return "unknown"
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.is_loopback or addr.is_private or addr.is_link_local:
            return "internal"
        if addr.is_multicast:
            return "multicast"
        return "external"
    except ValueError:
        return "unknown"


def _parse_tls_extensions(ext_data: bytes, meta: dict[str, Any]) -> tuple[list[int], list[int], list[int]]:
    pos = 0
    end = len(ext_data)
    exts: list[int] = []
    curves: list[int] = []
    ec_formats: list[int] = []
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack("!HH", ext_data[pos : pos + 4])
        pos += 4
        if pos + ext_len > end:
            break
        if ext_type not in TLS_GREASE:
            exts.append(ext_type)
        val = ext_data[pos : pos + ext_len]
        if ext_type == 0x0000 and len(val) >= 5:  # server_name
            list_len = struct.unpack("!H", val[0:2])[0]
            if list_len >= 3 and val[2] == 0:
                name_len = struct.unpack("!H", val[3:5])[0]
                meta["tls_sni"] = val[5 : 5 + name_len].decode("utf-8", errors="replace")
        elif ext_type == 0x000A and len(val) >= 2:  # supported_groups (elliptic_curves)
            g_len = struct.unpack("!H", val[0:2])[0]
            for j in range(2, min(2 + g_len, len(val) - 1), 2):
                grp = struct.unpack("!H", val[j : j + 2])[0]
                if grp not in TLS_GREASE:
                    curves.append(grp)
        elif ext_type == 0x000B and len(val) >= 1:  # ec_point_formats
            f_len = val[0]
            for j in range(1, min(1 + f_len, len(val))):
                ec_formats.append(val[j])
        elif ext_type == 0x0010 and len(val) >= 3:  # ALPN
            alpn_list_len = struct.unpack("!H", val[0:2])[0]
            apos = 2
            alpns = []
            while apos < min(2 + alpn_list_len, len(val)):
                plen = val[apos]
                apos += 1
                if apos + plen <= len(val):
                    alpns.append(val[apos : apos + plen].decode("utf-8", errors="replace"))
                apos += plen
            if alpns:
                meta["tls_alpn"] = ",".join(alpns)
        pos += ext_len
    return exts, curves, ec_formats


def _parse_tls_handshake(payload: bytes) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if len(payload) < 9 or payload[0] != 22:
        return meta
    rec_version = struct.unpack("!H", payload[1:3])[0]
    meta["tls_version"] = TLS_VERSIONS.get(rec_version, f"0x{rec_version:04x}")
    hs_type = payload[5]
    meta["tls_handshake_type"] = TLS_HANDSHAKE_TYPES.get(hs_type, f"Type {hs_type}")

    try:
        pos = 9
        if hs_type == 1:  # ClientHello
            if pos + 34 > len(payload):
                return meta
            client_ver = struct.unpack("!H", payload[pos : pos + 2])[0]
            meta["tls_version"] = TLS_VERSIONS.get(client_ver, meta["tls_version"])
            pos += 34
            if pos >= len(payload):
                return meta
            sid_len = payload[pos]
            pos += 1 + sid_len
            if pos + 2 > len(payload):
                return meta
            cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
            ciphers = []
            for j in range(pos + 2, min(pos + 2 + cs_len, len(payload) - 1), 2):
                c = struct.unpack("!H", payload[j : j + 2])[0]
                if c not in TLS_GREASE:
                    ciphers.append(c)
            pos += 2 + cs_len
            if pos >= len(payload):
                return meta
            comp_len = payload[pos]
            pos += 1 + comp_len
            exts, curves, ec_formats = [], [], []
            if pos + 2 <= len(payload):
                ext_total_len = struct.unpack("!H", payload[pos : pos + 2])[0]
                pos += 2
                exts, curves, ec_formats = _parse_tls_extensions(payload[pos : pos + ext_total_len], meta)
            ja3_raw = (
                f"{client_ver},"
                f"{'-'.join(str(c) for c in ciphers)},"
                f"{'-'.join(str(e) for e in exts)},"
                f"{'-'.join(str(g) for g in curves)},"
                f"{'-'.join(str(f) for f in ec_formats)}"
            )
            meta["tls_ja3"] = hashlib.md5(ja3_raw.encode("ascii")).hexdigest()

            ver_map = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}
            ja4_ver = ver_map.get(client_ver, "00")
            sni_flag = "d" if meta.get("tls_sni") else "i"
            alpn_raw = meta.get("tls_alpn", "").split(",")[0]
            alpn_2 = (alpn_raw[0] + alpn_raw[-1]) if len(alpn_raw) >= 2 else "00"
            ja4_a = f"t{ja4_ver}{sni_flag}{min(99, len(ciphers)):02d}{min(99, len(exts)):02d}{alpn_2}"
            ja4_b_str = ",".join(f"{c:04x}" for c in sorted(ciphers))
            ja4_b = hashlib.sha256(ja4_b_str.encode("ascii")).hexdigest()[:12] if ja4_b_str else "000000000000"
            ja4_c_exts = sorted(e for e in exts if e not in (0x0000, 0x0010))
            ja4_c_str = ",".join(f"{e:04x}" for e in ja4_c_exts)
            ja4_c = hashlib.sha256(ja4_c_str.encode("ascii")).hexdigest()[:12] if ja4_c_str else "000000000000"
            meta["tls_ja4"] = f"{ja4_a}_{ja4_b}_{ja4_c}"

        elif hs_type == 2:  # ServerHello
            if pos + 34 > len(payload):
                return meta
            server_ver = struct.unpack("!H", payload[pos : pos + 2])[0]
            meta["tls_version"] = TLS_VERSIONS.get(server_ver, meta["tls_version"])
            pos += 34
            if pos >= len(payload):
                return meta
            sid_len = payload[pos]
            pos += 1 + sid_len
            if pos + 3 > len(payload):
                return meta
            cipher = struct.unpack("!H", payload[pos : pos + 2])[0]
            meta["tls_cipher_suite"] = TLS_CIPHER_SUITES.get(cipher, f"0x{cipher:04x}")
            pos += 3  # cipher (2) + compression (1)
            exts = []
            if pos + 2 <= len(payload):
                ext_total_len = struct.unpack("!H", payload[pos : pos + 2])[0]
                pos += 2
                exts, _, _ = _parse_tls_extensions(payload[pos : pos + ext_total_len], meta)
            ja3s_raw = f"{server_ver},{cipher},{'-'.join(str(e) for e in exts)}"
            meta["tls_ja3s"] = hashlib.md5(ja3s_raw.encode("ascii")).hexdigest()

        elif hs_type == 11:  # Certificate
            if pos + 6 <= len(payload):
                cert_list_len = int.from_bytes(payload[pos : pos + 3], "big")
                pos += 3
                if cert_list_len >= 3 and pos + 3 <= len(payload):
                    cert_len = int.from_bytes(payload[pos : pos + 3], "big")
                    pos += 3
                    if pos + cert_len <= len(payload):
                        cert = x509.load_der_x509_certificate(payload[pos : pos + cert_len])
                        meta["tls_cert_subject"] = cert.subject.rfc4514_string()
                        meta["tls_cert_issuer"] = cert.issuer.rfc4514_string()
                        if cert.subject == cert.issuer:
                            meta["tls_cert_self_signed"] = True
                        if cert.not_valid_after_utc < datetime.now(timezone.utc):
                            meta["tls_cert_expired"] = True
                        try:
                            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                            dns_names = san.value.get_values_for_type(x509.DNSName)
                            if dns_names:
                                meta["tls_cert_san"] = dns_names[:10]
                        except x509.ExtensionNotFound:
                            pass
    except Exception:
        pass
    return meta


def _parse_http_payload(payload: bytes) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if not payload:
        return meta
    try:
        text = payload[:4096].decode("latin-1")
        lines = text.split("\r\n")
        if not lines:
            return meta
        first_line = lines[0]
        if any(payload.startswith(m) for m in HTTP_METHODS):
            parts = first_line.split(" ")
            if len(parts) >= 2:
                meta["http_method"] = parts[0]
                meta["http_uri"] = parts[1]
                if len(parts) >= 3:
                    meta["http_version"] = parts[2]
        elif first_line.startswith("HTTP/"):
            parts = first_line.split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                meta["http_version"] = parts[0]
                meta["http_status"] = int(parts[1])
                if len(parts) >= 3:
                    meta["http_reason"] = parts[2]
        else:
            return meta

        for line in lines[1:]:
            if not line:
                break
            if ":" in line:
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                if kl == "host":
                    meta["http_host"] = v.strip()
                elif kl == "user-agent":
                    meta["http_user_agent"] = v.strip()
                elif kl == "content-type":
                    meta["http_content_type"] = v.strip()
    except Exception:
        pass
    return meta


def _parse_dns_payload(payload: bytes) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    try:
        dns = dpkt.dns.DNS(payload)
        meta["dns_id"] = dns.id
        meta["dns_qr"] = "response" if dns.qr else "query"
        if dns.qd:
            q = dns.qd[0]
            meta["dns_qry_name"] = q.name
            meta["dns_qry_type"] = DNS_QTYPE_MAP.get(q.type, str(q.type))
        if dns.an:
            answers = []
            for rr in dns.an:
                if hasattr(rr, "ip"):
                    answers.append(ip_to_str(rr.ip))
                elif hasattr(rr, "ip6"):
                    answers.append(ip_to_str(rr.ip6))
                elif hasattr(rr, "cname"):
                    answers.append(rr.cname)
            if answers:
                meta["dns_answers"] = answers
    except Exception:
        pass
    return meta


def _parse_ssh_payload(payload: bytes) -> dict[str, Any]:
    if payload.startswith(b"SSH-"):
        banner = payload.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        return {"ssh_banner": banner}
    return {}


def _parse_ntp_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) < 48:
        return {}
    first = payload[0]
    vn = (first >> 3) & 0x07
    mode = first & 0x07
    return {
        "ntp_version": vn,
        "ntp_mode": NTP_MODES.get(mode, str(mode)),
    }


def _parse_dhcp_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) < 240:
        return {}
    if payload[236:240] != b"\x63\x82\x53\x63":  # DHCP magic cookie
        return {}
    op = payload[0]
    ciaddr = ip_to_str(payload[12:16])
    yiaddr = ip_to_str(payload[16:20])
    meta: dict[str, Any] = {
        "dhcp_op": "Request" if op == 1 else "Reply" if op == 2 else str(op),
        "dhcp_ciaddr": ciaddr,
        "dhcp_yiaddr": yiaddr,
    }
    pos = 240
    while pos < len(payload):
        opt = payload[pos]
        if opt == 255:
            break
        if opt == 0:
            pos += 1
            continue
        if pos + 1 >= len(payload):
            break
        olen = payload[pos + 1]
        oval = payload[pos + 2 : pos + 2 + olen]
        if opt == 53 and len(oval) >= 1:
            meta["dhcp_msg_type"] = DHCP_MSG_TYPES.get(oval[0], str(oval[0]))
        elif opt == 12 and len(oval) >= 1:
            meta["dhcp_hostname"] = oval.decode("utf-8", errors="replace").strip("\x00")
        pos += 2 + olen
    return meta


def _parse_modbus_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) < 8:
        return {}
    trans_id, proto_id, length, unit_id, func = struct.unpack("!HHHBB", payload[:8])
    if proto_id != 0 or length < 2:
        return {}
    func_base = func & 0x7F
    meta: dict[str, Any] = {
        "modbus_trans_id": trans_id,
        "modbus_unit_id": unit_id,
        "modbus_func_code": func,
        "modbus_func_name": MODBUS_FUNCTIONS.get(func_base, f"Func {func_base}"),
    }
    if func_base in MODBUS_WRITE_FUNCS:
        meta["ics_write"] = True
    return meta


def _parse_s7comm_payload(payload: bytes) -> dict[str, Any]:
    # TPKT (4B: 0x03, 0x00, len) + COTP (min 3B) + S7 (0x32)
    if len(payload) < 17 or payload[0:2] != b"\x03\x00":
        return {}
    s7_idx = payload.find(b"\x32", 4, 12)
    if s7_idx == -1 or s7_idx + 10 > len(payload):
        return {}
    rosctr = payload[s7_idx + 1]
    meta: dict[str, Any] = {
        "s7_rosctr": S7_ROSCTR.get(rosctr, str(rosctr)),
    }
    if s7_idx + 10 < len(payload):
        func = payload[s7_idx + 10]
        meta["s7_func"] = S7_FUNCS.get(func, f"0x{func:02x}")
        if func == 0x05:
            meta["ics_write"] = True
    return meta


def _parse_dnp3_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) < 10 or payload[0:2] != b"\x05\x64":
        return {}
    length = payload[2]
    ctrl = payload[3]
    dst, src = struct.unpack("<HH", payload[4:8])
    return {
        "dnp3_length": length,
        "dnp3_ctrl": f"0x{ctrl:02x}",
        "dnp3_src": src,
        "dnp3_dst": dst,
    }


def _parse_bacnet_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) < 4 or payload[0] != 0x81:
        return {}
    bvlc_func = payload[1]
    bvlc_len = struct.unpack("!H", payload[2:4])[0]
    return {
        "bacnet_bvlc_func": BACNET_BVLC_FUNCS.get(bvlc_func, f"0x{bvlc_func:02x}"),
        "bacnet_length": bvlc_len,
    }


def _parse_ftp_payload(payload: bytes) -> dict[str, Any]:
    line = payload.split(b"\r\n", 1)[0].decode("latin-1", errors="replace").strip()
    if not line:
        return {}
    cmd = line.split(" ", 1)[0].upper()
    if cmd in ("USER", "PASS", "RETR", "STOR", "LIST", "PWD", "CWD", "PORT", "PASV", "QUIT"):
        return {"ftp_command": line[:128]}
    if len(cmd) == 3 and cmd.isdigit():
        return {"ftp_response": line[:128]}
    return {}


def _parse_smtp_payload(payload: bytes) -> dict[str, Any]:
    line = payload.split(b"\r\n", 1)[0].decode("latin-1", errors="replace").strip()
    if not line:
        return {}
    upper = line.upper()
    if any(upper.startswith(p) for p in ("EHLO ", "HELO ", "MAIL FROM:", "RCPT TO:", "DATA", "STARTTLS", "QUIT")):
        return {"smtp_command": line[:128]}
    if len(line) >= 3 and line[:3].isdigit() and (len(line) == 3 or line[3] in (" ", "-")):
        return {"smtp_response": line[:128]}
    return {}


def _parse_smb2_payload(payload: bytes) -> dict[str, Any]:
    # NetBIOS Session Service (4B) + \xfeSMB or direct \xfeSMB
    idx = payload.find(b"\xfeSMB", 0, 8)
    if idx == -1 or idx + 16 > len(payload):
        return {}
    cmd = struct.unpack("<H", payload[idx + 12 : idx + 14])[0]
    smb_cmds = {
        0x0000: "Negotiate", 0x0001: "Session Setup", 0x0003: "Tree Connect",
        0x0005: "Create", 0x0006: "Close", 0x0008: "Read", 0x0009: "Write",
    }
    return {"smb_version": 2, "smb_command": smb_cmds.get(cmd, f"0x{cmd:04x}")}


def _parse_http2_payload(payload: bytes) -> dict[str, Any]:
    if payload.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
        return {"http2_preface": True}
    return {}


def _parse_quic_payload(payload: bytes) -> dict[str, Any]:
    # RFC 9000 Long Header: first bit 1, fixed bit 1 (0xc0), 4-byte version
    if len(payload) < 7 or (payload[0] & 0xC0) != 0xC0:
        return {}
    version = struct.unpack("!I", payload[1:5])[0]
    if version == 0:
        return {"quic_type": "Version Negotiation"}
    dcid_len = payload[5]
    pos = 6 + dcid_len
    if pos >= len(payload):
        return {}
    scid_len = payload[pos]
    dcid = payload[6 : 6 + dcid_len].hex()
    scid = payload[pos + 1 : pos + 1 + scid_len].hex()
    return {
        "quic_version": f"0x{version:08x}",
        "quic_dcid": dcid,
        "quic_scid": scid,
    }


def _unwrap_vlan_mpls(raw_bytes: bytes, ethertype: int, offset: int) -> tuple[Any, int, dict[str, Any]]:
    tunnel_meta: dict[str, Any] = {}
    vlans: list[int] = []
    pos = offset
    etype = ethertype

    # Unwrap 802.1Q (0x8100) and QinQ (0x88a8)
    while etype in (0x8100, 0x88A8) and pos + 4 <= len(raw_bytes):
        tci, inner_etype = struct.unpack("!HH", raw_bytes[pos : pos + 4])
        vlans.append(tci & 0x0FFF)
        pos += 4
        etype = inner_etype
    if vlans:
        tunnel_meta["vlan_ids"] = vlans

    # Unwrap MPLS (0x8847)
    if etype == 0x8847:
        labels: list[int] = []
        while pos + 4 <= len(raw_bytes):
            entry = struct.unpack("!I", raw_bytes[pos : pos + 4])[0]
            labels.append((entry >> 12) & 0xFFFFF)
            pos += 4
            if entry & 0x0100:  # Bottom of stack
                break
        if labels:
            tunnel_meta["mpls_labels"] = labels
        inner = raw_bytes[pos:]
        if inner and (inner[0] >> 4) == 6:
            return dpkt.ip6.IP6(inner), pos, tunnel_meta
        return dpkt.ip.IP(inner), pos, tunnel_meta

    inner = raw_bytes[pos:]
    if etype == dpkt.ethernet.ETH_TYPE_IP:
        return dpkt.ip.IP(inner), pos, tunnel_meta
    if etype == dpkt.ethernet.ETH_TYPE_IP6:
        return dpkt.ip6.IP6(inner), pos, tunnel_meta
    if etype == dpkt.ethernet.ETH_TYPE_ARP:
        return dpkt.arp.ARP(inner), pos, tunnel_meta
    return None, pos, tunnel_meta


def _parse_link_layer(raw_bytes: bytes, linktype: int):
    if linktype == 1:
        eth = dpkt.ethernet.Ethernet(raw_bytes)
        if eth.type in (0x8100, 0x88A8, 0x8847):
            net, off, tmeta = _unwrap_vlan_mpls(raw_bytes, eth.type, 14)
            return eth, net, off, tmeta
        return eth, eth.data, 14, {}
    if linktype == 101:
        if raw_bytes and (raw_bytes[0] >> 4) == 6:
            return None, dpkt.ip6.IP6(raw_bytes), 0, {}
        return None, dpkt.ip.IP(raw_bytes), 0, {}
    if linktype == 113:
        sll = dpkt.sll.SLL(raw_bytes)
        return sll, sll.data, 16, {}
    eth = dpkt.ethernet.Ethernet(raw_bytes)
    return eth, eth.data, 14, {}


def _detect_cleartext_creds(payload: bytes) -> bool:
    if not payload:
        return False
    low = payload[:2048].lower()
    if b"authorization: basic " in low or b"authorization: bearer " in low:
        return True
    if payload.startswith((b"PASS ", b"AUTH PLAIN", b"AUTH LOGIN")):
        return True
    if b"-----begin " in low and b"private key-----" in low:
        return True
    return False


def decode_packet(raw_bytes: bytes, linktype: int = 1) -> dict[str, Any]:
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol = "UNKNOWN"
    transport_protocol: Optional[str] = None
    tcp_flags: Optional[str] = None
    tcp_seq: Optional[int] = None
    info = f"Length={len(raw_bytes)}"
    meta: dict[str, Any] = {}
    app_payload = b""

    try:
        link_obj, network, _, tunnel_meta = _parse_link_layer(raw_bytes, linktype)
        if tunnel_meta:
            meta.update(tunnel_meta)
        if isinstance(link_obj, dpkt.ethernet.Ethernet):
            meta["eth_src"] = mac_to_str(link_obj.src)
            meta["eth_dst"] = mac_to_str(link_obj.dst)
            protocol = "ETH"

        # Unwrap GRE tunnel if present
        if isinstance(network, dpkt.ip.IP) and network.p == 47 and isinstance(network.data, dpkt.gre.GRE):
            meta["tunnel_type"] = "GRE"
            gre = network.data
            if isinstance(gre.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                network = gre.data
            elif isinstance(gre.data, dpkt.ethernet.Ethernet):
                network = gre.data.data

        # Unwrap VXLAN (UDP port 4789) if present
        if isinstance(network, (dpkt.ip.IP, dpkt.ip6.IP6)) and isinstance(network.data, dpkt.udp.UDP):
            u = network.data
            if 4789 in (u.sport, u.dport) and len(bytes(u.data)) >= 22:
                vxlan_raw = bytes(u.data)
                vni = int.from_bytes(vxlan_raw[4:7], "big")
                meta["tunnel_type"] = "VXLAN"
                meta["vxlan_vni"] = vni
                inner_eth = dpkt.ethernet.Ethernet(vxlan_raw[8:])
                if isinstance(inner_eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    network = inner_eth.data

        if isinstance(network, dpkt.arp.ARP):
            protocol = "ARP"
            transport_protocol = "ARP"
            src_ip = ip_to_str(network.spa)
            dst_ip = ip_to_str(network.tpa)
            op = "Request" if network.op == 1 else "Reply" if network.op == 2 else str(network.op)
            meta["arp_op"] = op
            info = (
                f"ARP {op}: Who has {dst_ip}? Tell {src_ip}"
                if network.op == 1
                else f"ARP {op}: {src_ip} is at {mac_to_str(network.sha)}"
            )

        elif isinstance(network, (dpkt.ip.IP, dpkt.ip6.IP6)):
            src_ip = ip_to_str(network.src)
            dst_ip = ip_to_str(network.dst)
            if isinstance(network, dpkt.ip.IP):
                meta["ip_version"] = 4
                meta["ip_ttl"] = network.ttl
                frag_off = network.offset * 8
                more_frags = bool(network.mf)
                if frag_off > 0 or more_frags:
                    meta["ip_fragmented"] = True
                    meta["ip_frag_id"] = network.id
                    meta["ip_frag_offset"] = frag_off
                    meta["ip_frag_mf"] = more_frags
                    meta["ip_proto_num"] = network.p
                    if frag_off > 0:
                        protocol = f"IP_FRAG_{network.p}"
                        transport_protocol = protocol
                        info = f"IPv4 Fragment ID=0x{network.id:04x} Offset={frag_off} MF={int(more_frags)}"
                        flow_id = compute_flow_id(src_ip, None, dst_ip, None, protocol)
                        return {
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "src_port": None,
                            "dst_port": None,
                            "protocol": protocol,
                            "transport_protocol": transport_protocol,
                            "packet_length": len(raw_bytes),
                            "tcp_flags": None,
                            "tcp_seq": None,
                            "info": info,
                            "flow_id": flow_id,
                            "encryption_status": "Cleartext",
                            "metadata_json": meta,
                            "app_payload": bytes(network.data) if network.data else b"",
                        }
            else:
                meta["ip_version"] = 6
                meta["ip_ttl"] = network.hlim

            transport = network.data

            if isinstance(transport, dpkt.tcp.TCP):
                transport_protocol = "TCP"
                protocol = "TCP"
                src_port = transport.sport
                dst_port = transport.dport
                tcp_seq = transport.seq
                tcp_flags = format_tcp_flags(transport.flags)
                app_payload = bytes(transport.data) if transport.data else b""
                flag_str = f"[{tcp_flags}]" if tcp_flags else ""
                info = f"{src_port} -> {dst_port} {flag_str} Seq={transport.seq} Ack={transport.ack} Win={transport.win} Len={len(app_payload)}".strip()

                if app_payload:
                    http_meta = _parse_http_payload(app_payload)
                    if http_meta:
                        protocol = "HTTP"
                        meta.update(http_meta)
                        if "http_method" in http_meta:
                            info = f"{http_meta['http_method']} {http_meta.get('http_uri', '')} {http_meta.get('http_version', '')}".strip()
                        elif "http_status" in http_meta:
                            info = f"{http_meta.get('http_version', 'HTTP')} {http_meta['http_status']} {http_meta.get('http_reason', '')}".strip()
                    elif (ssh_meta := _parse_ssh_payload(app_payload)):
                        protocol = "SSH"
                        meta.update(ssh_meta)
                        info = f"SSH {ssh_meta['ssh_banner']}"
                    elif (tls_meta := _parse_tls_handshake(app_payload)):
                        protocol = "TLS"
                        meta.update(tls_meta)
                        sni = tls_meta.get("tls_sni")
                        hs = tls_meta.get("tls_handshake_type", "Handshake")
                        info = f"TLS {hs}" + (f" (SNI={sni})" if sni else "")
                    elif 53 in (src_port, dst_port) and len(app_payload) > 2:
                        dns_meta = _parse_dns_payload(app_payload[2:])
                        if dns_meta:
                            protocol = "DNS"
                            meta.update(dns_meta)
                    elif 502 in (src_port, dst_port):
                        mb_meta = _parse_modbus_payload(app_payload)
                        if mb_meta:
                            protocol = "MODBUS"
                            meta.update(mb_meta)
                            info = f"Modbus/TCP Unit={mb_meta['modbus_unit_id']} {mb_meta['modbus_func_name']}"
                    elif 102 in (src_port, dst_port):
                        s7_meta = _parse_s7comm_payload(app_payload)
                        if s7_meta:
                            protocol = "S7COMM"
                            meta.update(s7_meta)
                            info = f"S7comm {s7_meta['s7_rosctr']} {s7_meta.get('s7_func', '')}".strip()
                    elif 20000 in (src_port, dst_port):
                        dnp_meta = _parse_dnp3_payload(app_payload)
                        if dnp_meta:
                            protocol = "DNP3"
                            meta.update(dnp_meta)
                            info = f"DNP3 Src={dnp_meta['dnp3_src']} Dst={dnp_meta['dnp3_dst']}"
                    elif (h2_meta := _parse_http2_payload(app_payload)):
                        protocol = "HTTP2"
                        meta.update(h2_meta)
                        info = "HTTP/2 Connection Preface"
                    elif 21 in (src_port, dst_port) and (ftp_meta := _parse_ftp_payload(app_payload)):
                        protocol = "FTP"
                        meta.update(ftp_meta)
                        info = f"FTP {ftp_meta.get('ftp_command') or ftp_meta.get('ftp_response')}"
                    elif {src_port, dst_port} & {25, 587} and (smtp_meta := _parse_smtp_payload(app_payload)):
                        protocol = "SMTP"
                        meta.update(smtp_meta)
                        info = f"SMTP {smtp_meta.get('smtp_command') or smtp_meta.get('smtp_response')}"
                    elif 445 in (src_port, dst_port) and (smb_meta := _parse_smb2_payload(app_payload)):
                        protocol = "SMB"
                        meta.update(smb_meta)
                        info = f"SMB2 {smb_meta['smb_command']}"
                    elif (plug_meta := run_dissector_plugins(raw_bytes, src_port, dst_port, app_payload)):
                        protocol = str(plug_meta.pop("protocol", protocol)).upper()
                        if "info" in plug_meta:
                            info = str(plug_meta.pop("info"))
                        meta.update(plug_meta)

            elif isinstance(transport, dpkt.udp.UDP):
                transport_protocol = "UDP"
                protocol = "UDP"
                src_port = transport.sport
                dst_port = transport.dport
                app_payload = bytes(transport.data) if transport.data else b""
                info = f"{src_port} -> {dst_port} Len={len(app_payload)}"

                if 53 in (src_port, dst_port) or 5353 in (src_port, dst_port):
                    dns_meta = _parse_dns_payload(app_payload)
                    if dns_meta:
                        protocol = "DNS"
                        meta.update(dns_meta)
                        qname = dns_meta.get("dns_qry_name", "")
                        qtype = dns_meta.get("dns_qry_type", "")
                        qr = dns_meta.get("dns_qr", "query")
                        ans = dns_meta.get("dns_answers")
                        info = f"DNS {qr} {qtype} {qname} -> {', '.join(ans)}" if (qr == "response" and ans) else f"DNS {qr} {qtype} {qname}".strip()
                elif 123 in (src_port, dst_port):
                    ntp_meta = _parse_ntp_payload(app_payload)
                    if ntp_meta:
                        protocol = "NTP"
                        meta.update(ntp_meta)
                        info = f"NTPv{ntp_meta['ntp_version']} {ntp_meta['ntp_mode']}"
                elif {src_port, dst_port} & {67, 68}:
                    dhcp_meta = _parse_dhcp_payload(app_payload)
                    if dhcp_meta:
                        protocol = "DHCP"
                        meta.update(dhcp_meta)
                        info = f"DHCP {dhcp_meta.get('dhcp_msg_type', dhcp_meta['dhcp_op'])}"
                elif 47808 in (src_port, dst_port):
                    bac_meta = _parse_bacnet_payload(app_payload)
                    if bac_meta:
                        protocol = "BACNET"
                        meta.update(bac_meta)
                        info = f"BACnet/IP {bac_meta['bacnet_bvlc_func']}"
                elif 20000 in (src_port, dst_port):
                    dnp_meta = _parse_dnp3_payload(app_payload)
                    if dnp_meta:
                        protocol = "DNP3"
                        meta.update(dnp_meta)
                        info = f"DNP3 Src={dnp_meta['dnp3_src']} Dst={dnp_meta['dnp3_dst']}"
                elif {src_port, dst_port} & {443, 8443} and (quic_meta := _parse_quic_payload(app_payload)):
                    protocol = "QUIC"
                    meta.update(quic_meta)
                    info = f"QUIC {quic_meta.get('quic_version', quic_meta.get('quic_type', ''))}".strip()
                elif (plug_meta := run_dissector_plugins(raw_bytes, src_port, dst_port, app_payload)):
                    protocol = str(plug_meta.pop("protocol", protocol)).upper()
                    if "info" in plug_meta:
                        info = str(plug_meta.pop("info"))
                    meta.update(plug_meta)

            elif isinstance(transport, dpkt.icmp.ICMP):
                transport_protocol = "ICMP"
                protocol = "ICMP"
                meta["icmp_type"] = transport.type
                meta["icmp_code"] = transport.code
                icmp_desc = {8: "Echo (ping) request", 0: "Echo (ping) reply", 3: "Destination unreachable", 11: "Time exceeded"}.get(
                    transport.type, f"Type={transport.type} Code={transport.code}"
                )
                info = f"ICMP {icmp_desc}"

            elif isinstance(transport, dpkt.icmp6.ICMP6):
                transport_protocol = "ICMPV6"
                protocol = "ICMPV6"
                meta["icmp_type"] = transport.type
                meta["icmp_code"] = transport.code
                info = f"ICMPv6 Type={transport.type} Code={transport.code}"

            else:
                protocol = f"IP_PROTO_{getattr(network, 'p', 'UNKNOWN')}"
                transport_protocol = protocol
                info = f"{src_ip} -> {dst_ip} {protocol}"

    except (dpkt.dpkt.UnpackError, ValueError, struct.error):
        pass

    if _detect_cleartext_creds(app_payload):
        meta["has_cleartext_creds"] = True
    encryption_status = "Encrypted (Metadata Only)" if protocol in ("TLS", "QUIC", "SSH") else "Cleartext"
    meta["encryption_status"] = encryption_status
    flow_id = compute_flow_id(src_ip, src_port, dst_ip, dst_port, transport_protocol or protocol)
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "transport_protocol": transport_protocol or protocol,
        "packet_length": len(raw_bytes),
        "tcp_flags": tcp_flags,
        "tcp_seq": tcp_seq,
        "info": info,
        "flow_id": flow_id,
        "encryption_status": encryption_status,
        "metadata_json": meta or None,
        "app_payload": app_payload,
    }


class IPv4FragmentReassembler:
    def __init__(self) -> None:
        self._buf: dict[tuple[str, str, int, int], list[tuple[int, bytes, bool]]] = {}

    def feed(self, raw_bytes: bytes, linktype: int = 1) -> Optional[dict[str, Any]]:
        try:
            _, network, _, _ = _parse_link_layer(raw_bytes, linktype)
            if not isinstance(network, dpkt.ip.IP):
                return None
            frag_off = network.offset * 8
            more_frags = bool(network.mf)
            if frag_off == 0 and not more_frags:
                return None
            key = (ip_to_str(network.src), ip_to_str(network.dst), network.id, network.p)
            frags = self._buf.setdefault(key, [])
            frags.append((frag_off, bytes(network.data), more_frags))
            if more_frags:
                return None
            # Final fragment received; attempt contiguous reassembly from offset 0
            ordered = sorted(frags, key=lambda x: x[0])
            if ordered[0][0] != 0:
                return None
            payload = bytearray()
            for off, chunk, _mf in ordered:
                if off > len(payload):
                    return None
                if off < len(payload):
                    chunk = chunk[len(payload) - off :]
                payload.extend(chunk)
            self._buf.pop(key, None)
            # Build synthetic IPv4 packet with reassembled payload to decode L4+L7
            synth_ip = dpkt.ip.IP(
                src=network.src,
                dst=network.dst,
                p=network.p,
                ttl=network.ttl,
                id=network.id,
                data=bytes(payload),
            )
            synth_ip.len = len(bytes(synth_ip))
            dec = decode_packet(bytes(synth_ip), linktype=101)
            if dec["metadata_json"] is None:
                dec["metadata_json"] = {}
            dec["metadata_json"]["ip_reassembled"] = True
            return dec
        except Exception:
            return None


def decode_packet_layers(
    raw_bytes: bytes,
    capture_index: int,
    timestamp: datetime,
    linktype: int = 1,
) -> list[dict[str, Any]]:
    layers: list[dict[str, Any]] = [
        {
            "name": "Frame",
            "summary": f"Frame {capture_index}: {len(raw_bytes)} bytes on wire",
            "offset": 0,
            "length": len(raw_bytes),
            "fields": [
                {"key": "Frame Number", "value": str(capture_index), "offset": 0, "length": len(raw_bytes)},
                {"key": "Arrival Time", "value": timestamp.isoformat(), "offset": 0, "length": 0},
                {"key": "Frame Length", "value": f"{len(raw_bytes)} bytes", "offset": 0, "length": len(raw_bytes)},
            ],
        }
    ]

    try:
        link_obj, network, net_offset, tunnel_meta = _parse_link_layer(raw_bytes, linktype)
        if isinstance(link_obj, dpkt.ethernet.Ethernet):
            layers.append(
                {
                    "name": "Ethernet II",
                    "summary": f"Src: {mac_to_str(link_obj.src)}, Dst: {mac_to_str(link_obj.dst)}",
                    "offset": 0,
                    "length": 14,
                    "fields": [
                        {"key": "Destination", "value": mac_to_str(link_obj.dst), "offset": 0, "length": 6},
                        {"key": "Source", "value": mac_to_str(link_obj.src), "offset": 6, "length": 6},
                        {"key": "Type", "value": f"0x{link_obj.type:04x}", "offset": 12, "length": 2},
                    ],
                }
            )
        if tunnel_meta.get("vlan_ids"):
            layers.append(
                {
                    "name": "802.1Q Virtual LAN",
                    "summary": f"VLAN ID(s): {', '.join(str(v) for v in tunnel_meta['vlan_ids'])}",
                    "offset": 14,
                    "length": 4 * len(tunnel_meta["vlan_ids"]),
                    "fields": [{"key": "VLAN ID", "value": str(v), "offset": 14 + idx * 4, "length": 4} for idx, v in enumerate(tunnel_meta["vlan_ids"])],
                }
            )
        if tunnel_meta.get("mpls_labels"):
            layers.append(
                {
                    "name": "MultiProtocol Label Switching",
                    "summary": f"Label(s): {', '.join(str(l) for l in tunnel_meta['mpls_labels'])}",
                    "offset": net_offset - 4 * len(tunnel_meta["mpls_labels"]),
                    "length": 4 * len(tunnel_meta["mpls_labels"]),
                    "fields": [{"key": "MPLS Label", "value": str(l), "offset": net_offset - 4, "length": 4} for l in tunnel_meta["mpls_labels"]],
                }
            )

        if isinstance(network, dpkt.arp.ARP):
            layers.append(
                {
                    "name": "Address Resolution Protocol",
                    "summary": f"ARP ({'request' if network.op == 1 else 'reply'})",
                    "offset": net_offset,
                    "length": 28,
                    "fields": [
                        {"key": "Opcode", "value": str(network.op), "offset": net_offset + 6, "length": 2},
                        {"key": "Sender MAC", "value": mac_to_str(network.sha), "offset": net_offset + 8, "length": 6},
                        {"key": "Sender IP", "value": ip_to_str(network.spa), "offset": net_offset + 14, "length": 4},
                        {"key": "Target MAC", "value": mac_to_str(network.tha), "offset": net_offset + 18, "length": 6},
                        {"key": "Target IP", "value": ip_to_str(network.tpa), "offset": net_offset + 24, "length": 4},
                    ],
                }
            )
        elif isinstance(network, dpkt.ip.IP):
            ip_hlen = network.hl * 4
            layers.append(
                {
                    "name": "Internet Protocol Version 4",
                    "summary": f"Src: {ip_to_str(network.src)}, Dst: {ip_to_str(network.dst)}",
                    "offset": net_offset,
                    "length": ip_hlen,
                    "fields": [
                        {"key": "Version", "value": "4", "offset": net_offset, "length": 1},
                        {"key": "Header Length", "value": f"{ip_hlen} bytes", "offset": net_offset, "length": 1},
                        {"key": "Total Length", "value": str(network.len), "offset": net_offset + 2, "length": 2},
                        {"key": "Identification", "value": f"0x{network.id:04x}", "offset": net_offset + 4, "length": 2},
                        {"key": "TTL", "value": str(network.ttl), "offset": net_offset + 8, "length": 1},
                        {"key": "Protocol", "value": str(network.p), "offset": net_offset + 9, "length": 1},
                        {"key": "Source Address", "value": ip_to_str(network.src), "offset": net_offset + 12, "length": 4},
                        {"key": "Destination Address", "value": ip_to_str(network.dst), "offset": net_offset + 16, "length": 4},
                    ],
                }
            )
            _append_transport_layers(layers, network.data, net_offset + ip_hlen)
        elif isinstance(network, dpkt.ip6.IP6):
            layers.append(
                {
                    "name": "Internet Protocol Version 6",
                    "summary": f"Src: {ip_to_str(network.src)}, Dst: {ip_to_str(network.dst)}",
                    "offset": net_offset,
                    "length": 40,
                    "fields": [
                        {"key": "Version", "value": "6", "offset": net_offset, "length": 1},
                        {"key": "Payload Length", "value": str(network.plen), "offset": net_offset + 4, "length": 2},
                        {"key": "Next Header", "value": str(network.nxt), "offset": net_offset + 6, "length": 1},
                        {"key": "Hop Limit", "value": str(network.hlim), "offset": net_offset + 7, "length": 1},
                        {"key": "Source Address", "value": ip_to_str(network.src), "offset": net_offset + 8, "length": 16},
                        {"key": "Destination Address", "value": ip_to_str(network.dst), "offset": net_offset + 24, "length": 16},
                    ],
                }
            )
            _append_transport_layers(layers, network.data, net_offset + 40)
    except Exception:
        pass

    return layers


def _append_transport_layers(layers: list[dict[str, Any]], transport: Any, offset: int) -> None:
    if isinstance(transport, dpkt.tcp.TCP):
        flags_str = format_tcp_flags(transport.flags)
        tcp_hlen = transport.off * 4
        payload = bytes(transport.data) if transport.data else b""
        layers.append(
            {
                "name": "Transmission Control Protocol",
                "summary": f"Src Port: {transport.sport}, Dst Port: {transport.dport}, Seq: {transport.seq}, Ack: {transport.ack}, Len: {len(payload)}",
                "offset": offset,
                "length": tcp_hlen,
                "fields": [
                    {"key": "Source Port", "value": str(transport.sport), "offset": offset, "length": 2},
                    {"key": "Destination Port", "value": str(transport.dport), "offset": offset + 2, "length": 2},
                    {"key": "Sequence Number", "value": str(transport.seq), "offset": offset + 4, "length": 4},
                    {"key": "Acknowledgment Number", "value": str(transport.ack), "offset": offset + 8, "length": 4},
                    {"key": "Header Length", "value": f"{tcp_hlen} bytes", "offset": offset + 12, "length": 1},
                    {"key": "Flags", "value": f"0x{transport.flags:02x} ({flags_str})", "offset": offset + 13, "length": 1},
                    {"key": "Window", "value": str(transport.win), "offset": offset + 14, "length": 2},
                    {"key": "Checksum", "value": f"0x{transport.sum:04x}", "offset": offset + 16, "length": 2},
                    {"key": "Payload Length", "value": str(len(payload)), "offset": offset + tcp_hlen, "length": len(payload)},
                ],
            }
        )
        if payload:
            _append_app_layer(layers, payload, transport.sport, transport.dport, offset + tcp_hlen)

    elif isinstance(transport, dpkt.udp.UDP):
        payload = bytes(transport.data) if transport.data else b""
        layers.append(
            {
                "name": "User Datagram Protocol",
                "summary": f"Src Port: {transport.sport}, Dst Port: {transport.dport}, Length: {transport.ulen}",
                "offset": offset,
                "length": 8,
                "fields": [
                    {"key": "Source Port", "value": str(transport.sport), "offset": offset, "length": 2},
                    {"key": "Destination Port", "value": str(transport.dport), "offset": offset + 2, "length": 2},
                    {"key": "Length", "value": str(transport.ulen), "offset": offset + 4, "length": 2},
                    {"key": "Checksum", "value": f"0x{transport.sum:04x}", "offset": offset + 6, "length": 2},
                ],
            }
        )
        if payload:
            _append_app_layer(layers, payload, transport.sport, transport.dport, offset + 8)

    elif isinstance(transport, dpkt.icmp.ICMP):
        layers.append(
            {
                "name": "Internet Control Message Protocol",
                "summary": f"Type: {transport.type}, Code: {transport.code}",
                "offset": offset,
                "length": 4,
                "fields": [
                    {"key": "Type", "value": str(transport.type), "offset": offset, "length": 1},
                    {"key": "Code", "value": str(transport.code), "offset": offset + 1, "length": 1},
                    {"key": "Checksum", "value": f"0x{transport.sum:04x}", "offset": offset + 2, "length": 2},
                ],
            }
        )
    elif isinstance(transport, dpkt.icmp6.ICMP6):
        layers.append(
            {
                "name": "Internet Control Message Protocol v6",
                "summary": f"Type: {transport.type}, Code: {transport.code}",
                "offset": offset,
                "length": 4,
                "fields": [
                    {"key": "Type", "value": str(transport.type), "offset": offset, "length": 1},
                    {"key": "Code", "value": str(transport.code), "offset": offset + 1, "length": 1},
                    {"key": "Checksum", "value": f"0x{transport.sum:04x}", "offset": offset + 2, "length": 2},
                ],
            }
        )


def _append_app_layer(layers: list[dict[str, Any]], payload: bytes, sport: int, dport: int, offset: int) -> None:
    plen = len(payload)
    http_meta = _parse_http_payload(payload)
    if http_meta:
        fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in http_meta.items()]
        layers.append(
            {
                "name": "Hypertext Transfer Protocol",
                "summary": f"HTTP ({plen} bytes)",
                "offset": offset,
                "length": plen,
                "fields": fields,
            }
        )
        return

    ssh_meta = _parse_ssh_payload(payload)
    if ssh_meta:
        fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in ssh_meta.items()]
        layers.append({"name": "Secure Shell Protocol", "summary": ssh_meta["ssh_banner"], "offset": offset, "length": plen, "fields": fields})
        return

    tls_meta = _parse_tls_handshake(payload)
    if tls_meta:
        fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in tls_meta.items()]
        layers.append(
            {
                "name": "Transport Layer Security",
                "summary": f"TLS {tls_meta.get('tls_handshake_type', 'Record')}",
                "offset": offset,
                "length": plen,
                "fields": fields,
            }
        )
        return

    if 53 in (sport, dport) or 5353 in (sport, dport):
        dns_meta = _parse_dns_payload(payload)
        if dns_meta:
            fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in dns_meta.items()]
            layers.append(
                {
                    "name": "Domain Name System",
                    "summary": f"DNS {dns_meta.get('dns_qr', '')} {dns_meta.get('dns_qry_name', '')}".strip(),
                    "offset": offset,
                    "length": plen,
                    "fields": fields,
                }
            )
            return

    if 123 in (sport, dport):
        ntp_meta = _parse_ntp_payload(payload)
        if ntp_meta:
            fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in ntp_meta.items()]
            layers.append({"name": "Network Time Protocol", "summary": f"NTPv{ntp_meta['ntp_version']}", "offset": offset, "length": plen, "fields": fields})
            return

    if {sport, dport} & {67, 68}:
        dhcp_meta = _parse_dhcp_payload(payload)
        if dhcp_meta:
            fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in dhcp_meta.items()]
            layers.append({"name": "Dynamic Host Configuration Protocol", "summary": f"DHCP {dhcp_meta.get('dhcp_msg_type', '')}".strip(), "offset": offset, "length": plen, "fields": fields})
            return

    if 502 in (sport, dport):
        mb_meta = _parse_modbus_payload(payload)
        if mb_meta:
            fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in mb_meta.items()]
            layers.append({"name": "Modbus/TCP", "summary": mb_meta["modbus_func_name"], "offset": offset, "length": plen, "fields": fields})
            return

    if 102 in (sport, dport):
        s7_meta = _parse_s7comm_payload(payload)
        if s7_meta:
            fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in s7_meta.items()]
            layers.append({"name": "Siemens S7 Communication", "summary": f"S7 {s7_meta['s7_rosctr']}", "offset": offset, "length": plen, "fields": fields})
            return

    if 20000 in (sport, dport):
        dnp_meta = _parse_dnp3_payload(payload)
        if dnp_meta:
            fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in dnp_meta.items()]
            layers.append({"name": "DNP3", "summary": f"DNP3 {dnp_meta['dnp3_src']} -> {dnp_meta['dnp3_dst']}", "offset": offset, "length": plen, "fields": fields})
            return

    if 47808 in (sport, dport):
        bac_meta = _parse_bacnet_payload(payload)
        if bac_meta:
            fields = [{"key": k, "value": str(v), "offset": offset, "length": plen} for k, v in bac_meta.items()]
            layers.append({"name": "BACnet/IP", "summary": bac_meta["bacnet_bvlc_func"], "offset": offset, "length": plen, "fields": fields})
            return

    preview = payload[:256].decode("utf-8", errors="replace")
    layers.append(
        {
            "name": "Application Data",
            "summary": f"Data ({plen} bytes)",
            "offset": offset,
            "length": plen,
            "fields": [
                {"key": "Length", "value": str(plen), "offset": offset, "length": plen},
                {"key": "Preview", "value": preview, "offset": offset, "length": min(plen, 256)},
            ],
        }
    )


def format_hex_dump(raw_bytes: bytes, bytes_per_line: int = 16) -> list[dict[str, Any]]:
    lines = []
    for offset in range(0, len(raw_bytes), bytes_per_line):
        chunk = raw_bytes[offset : offset + bytes_per_line]
        hex_parts = [f"{b:02x}" for b in chunk]
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(
            {
                "offset": f"{offset:04x}",
                "raw_offset": offset,
                "hex": " ".join(hex_parts),
                "bytes": hex_parts,
                "ascii": ascii_part,
            }
        )
    return lines
