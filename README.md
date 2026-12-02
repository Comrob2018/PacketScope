# <img src="./frontend/favicon.svg" alt="PacketScope Logo" width="64"/> PacketScope

Python-based network packet analysis, session search, and threat-hunting platform combining **Wireshark-style deep packet inspection** with **Arkime-style timelines, SPIView, JA3 fingerprinting, HTTP file carving, and connection graphing**.

---

## Features

### Packet Ingestion & Dissection
- **PCAP & PCAP-NG Support**: Binary reader supporting little/big-endian microsecond & nanosecond PCAP and PCAP-NG (`SHB`, `IDB` with `if_tsresol`/`if_name`, `EPB`, `SPB`), preserving `linktype` (Ethernet, Raw IP, Linux SLL).
- **On-Demand Raw Byte Access**: Metadata is indexed in SQLite (WAL mode) while raw packet bytes remain in the original capture file, fetched via `raw_offset` and `raw_length`.
- **Background Ingestion**: Supports async background ingestion with live packet progress polling.
- **Protocol Coverage**: Ethernet II, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, HTTP, TLS (`ClientHello` SNI/ALPN, `ServerHello` cipher/ALPN, X.509 certificate subject/issuer/SANs), SSH banners, NTP, DHCP, plus deep ICS/OT dissectors for **Modbus/TCP**, **S7comm**, **DNP3**, and **BACnet/IP**.
- **3-Pane Packet Inspector**: Paginated packet list, expandable protocol layer tree with **click-to-highlight byte ranges**, synchronized Hex & ASCII dump, **analyst notes & bookmarks**, and keyboard navigation (`Ctrl+K` to focus filter, `ArrowUp`/`ArrowDown` to step rows).

### Security & Threat Hunting
- **JA3 / JA3S TLS Fingerprinting**: Computes MD5 JA3 and JA3S hashes from TLS handshakes (filtering GREASE values).
- **Session Auto-Tagging**: Automatically flags sessions during ingestion:
  - `internal`, `external-src`, `external-dst` (RFC1918/loopback vs. public IP classification)
  - `cleartext-http`, `non-standard-port`, `tcp-reset`
  - `high-entropy-dns` (Shannon entropy / long subdomain label detection)
  - `port-scan` (`>= 10` distinct destination ports between a host pair)
  - `beaconing-suspect` (regular inter-arrival intervals across `>= 4` repeated sessions)
  - `exfil-suspect` (asymmetric high-volume outbound transfers to external IPs)
  - `ics-ot` (Siemens S7 `102`, Modbus `502`, Red Lion Crimson `789`, Niagara Fox `1911`, EtherNet/IP `2222`/`44818`, IEC 60870-5-104 `2404`, OPC UA `4840`, GE SRTP `18245`, DNP3 `20000`, BACnet `47808`) and `ics-write` (Modbus/S7 write/control commands)
  - `metasploit-port` (port `4444` alert tag)
  - `ioc-match` and `rule:<name>` (IOC Watchlist & Signature Rules hits)
- **IOC Watchlist & Signature Rules (`Intel / Rules` Tab)**: Manage IP/Domain/JA3/SHA-256 watchlists and `contains` / `regex` / `hex` payload signature rules, and scan captures on demand.
- **Sequence-Aware TCP Stream Reassembly**: Reorders TCP segments by 32-bit sequence number, deduplicates/trims retransmissions, and detects sequence gaps.
- **HTTP File Carving & Hashing**: Extracts HTTP request/response bodies (supporting `Content-Length` and `Transfer-Encoding: chunked`), computes **SHA-256** and **MD5** hashes, and provides direct artifact downloads.
- **PCAP Export**: Export filtered packet sets or individual sessions back out as `.pcap` files.

### Arkime-Style Exploration & Capture Management
- **Sessions & Interactive Timeline**: Time-range bar (`Start`, `End`, `Bounding`, `Interval`, duration readout), `<canvas>` histogram (`Sessions | Packets | Bytes`, `Bars | Lines`, click-and-drag brush zoom), inline **`+`** SPI accordion with one-click filter pills, and **Session Inspector**.
- **SPIView & SPIGraph**: Multi-color stacked **SPIGraph** time-series chart (`service`, `protocol`, `tags`, `dst_port`, `src_ip`, `dst_ip`) paired with aggregated top unique values and counts across all SPI fields.
- **Conversations & Connections Graph**: Interactive force-directed network graph (internal green vs. external amber nodes, byte-weighted edges, draggable nodes) paired with a bidirectional `A <-> B` table and traffic ratio bars.
- **Statistics**: SQL-side aggregations for protocol distribution, top endpoints, and clickable timeline buckets.
- **Watch Folder & Live Capture (`Captures` Tab)**: Drop `.pcap`/`.pcapng` files into `data/watch/` for one-click scan & ingest, or run bounded live captures when `dumpcap`/`tshark` (Wireshark/Npcap) is installed.

---

## Quick Start

```bash
cd pcap_viewer
pip install -r requirements.txt
python -m uvicorn backend.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

### Running Tests

```bash
cd pcap_viewer
python -m pytest -v
```

---

## Filtering Guide by Tab

### 1. Packets Tab (Wireshark-Style Display Filter)
The **Display Filter** bar at the top of the **Packets** tab uses a safe recursive-descent parser (no raw SQL). It supports autocomplete suggestions, recent filter history, and quick-filter chips.

#### Bare Protocol Keywords
```text
tcp
udp
dns
http
tls
ssh
ntp
dhcp
icmp
icmpv6
arp
```

#### Supported Fields
| Field | Description | Example |
| :--- | :--- | :--- |
| `ip.addr` | Source or destination IP (supports CIDR) | `ip.addr == 10.0.0.0/8` |
| `ip.src` / `ip.dst` | Source or destination IP (supports CIDR) | `ip.src == 192.168.1.50` |
| `tcp.port` / `udp.port` / `port` | Source or destination port | `tcp.port == 443` |
| `tcp.srcport` / `tcp.dstport` | TCP source or destination port | `tcp.dstport == 502` |
| `udp.srcport` / `udp.dstport` | UDP source or destination port | `udp.dstport == 53` |
| `tcp.flags.syn` / `ack` / `fin` / `rst` / `psh` / `urg` | TCP flag state (`1` or `0`) | `tcp.flags.syn == 1` |
| `frame.len` | Packet length in bytes | `frame.len > 1000` |
| `frame.time_relative` | Seconds since capture start (requires a capture selected) | `frame.time_relative > 1.5` |
| `protocol` | Highest decoded protocol | `protocol == "HTTP"` |
| `flow.id` | Normalized 5-tuple flow identifier | `flow.id == "10.0.0.10:50001-93.184.216.34:80-TCP"` |
| `info` | Packet summary line | `info contains "GET"` |
| `dns.qry.name` / `dns.qry.type` | DNS query name or record type | `dns.qry.name contains "example"` |
| `http.request.method` / `http.host` / `http.request.uri` / `http.response.code` | HTTP metadata | `http.response.code == 200` |
| `tls.sni` / `tls.alpn` / `tls.cipher_suite` / `tls.cert.subject` | TLS handshake & cert metadata | `tls.sni == "secure.example.com"` |
| `ssh.banner` | SSH version banner | `ssh.banner contains "OpenSSH"` |

#### Operators & Boolean Logic
- **Comparisons**: `==`, `!=`, `>`, `>=`, `<`, `<=`
- **Substring**: `contains` (case-insensitive) — e.g. `dns.qry.name contains "corp"`
- **Regex**: `matches` — e.g. `dns.qry.name matches ".*\\.example\\.com$"`
- **Set Membership**: `in {...}` — e.g. `tcp.port in {80, 443, 8080}` or `protocol in {"HTTP", "TLS"}`
- **CIDR Subnets**: `ip.addr == 10.0.0.0/8` or `ip.src != 192.168.0.0/16`
- **Boolean & Grouping**: `&&` / `and`, `||` / `or`, `!` / `not`, `(...)`
  - Example: `(ip.addr == 10.0.0.0/8 && tcp.port in {80, 443}) || dns.qry.name contains "example"`
- **Exporting**: Click **Export PCAP** in the filter bar to download only the packets matching your current filter and time window.

---

### 2. Sessions Tab (Arkime-Style Search & Timeline)
- **Search Box (`q`)**: Case-insensitive search across `src_ip`, `dst_ip`, `service`, `protocol`, `flow_id`, and all extracted JSON metadata (tags like `metasploit-port` or `ics-ot`, DNS queries, HTTP hosts/URIs/User-Agents, TLS SNIs, JA3/JA3S hashes).
  - Examples: `example.com`, `external-dst`, `ics-ot`, `metasploit-port`, `MODBUS`, `10.0.0.10`
- **Sort Dropdown**: Order by `First Seen`, `Total Bytes`, `Packet Count`, or `Duration`.
- **Time-Range Bar & Timeline Brushing**:
  - Click and drag across the timeline `<canvas>` to zoom into a specific time window.
  - Switch between `Sessions`, `Packets`, and `Bytes` metrics, or `Bars` and `Lines` chart styles.
  - Use `Start` / `End` inputs with `Apply` or click `Reset` to clear the time window.
- **Inline `+` Accordion**: Click `+` on any session row to expand its SPI fields and click the inline `+` pill next to any value (e.g. a JA3 hash or SNI) to filter Sessions by that value.

---

### 3. SPIView & SPIGraph Tab
- Use the top search box to narrow the session set (same `q` syntax as the **Sessions** tab) and honor any active time window.
- Use the **SPIGraph** field selector (`Service`, `Protocol`, `Tags`, `Dst Port`, `Src IP`, `Dst IP`) to view stacked time-series trends.
- Click any value inside a field card (e.g., a `tls_ja3` hash, `http_hosts` entry, `dst_port`, or `tags` value) to jump straight to the **Sessions** tab filtered by that value.

---

### 4. Intel / Rules Tab
- Add **IOCs** (`ip`, `domain`, `ja3`, `sha256`) and **Signature Rules** (`contains`, `regex`, `hex`).
- Click **Scan Active Capture** to tag matching sessions with `ioc-match` and `rule:<name>`, then filter by those tags in **Sessions** or **SPIView**.

---

### 5. Conversations Tab & Connections Graph
- **Search Box**: Filter host pairs by IP address, protocol, or service (e.g. `10.0.0.10` or `TLS`).
- **Sort Dropdown**: Sort conversations by `Total Bytes`, `Total Packets`, `Session Count`, or `Duration`.
- **Connections Graph**: Click any node (green = internal, amber = external) to filter the table to that host, or drag nodes to rearrange the layout.
- **Row Actions**: Click **Packets** to jump to the **Packets** tab filtered to `(ip.src == A && ip.dst == B) || (ip.src == B && ip.dst == A)`, or **Sessions** to view flows involving Address A.

---

### 6. Statistics Tab
- Select a specific capture from the top **Capture** dropdown.
- Click any **Timeline** bar to brush-filter the **Packets** tab to that time bucket, or click any **Top Endpoint** IP row to apply `ip.addr == <IP>` in the **Packets** tab.
