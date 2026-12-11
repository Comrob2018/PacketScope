# <img src="./frontend/favicon.svg" alt="WireChisel Logo" width="38"/> WireChisel v1.1.0

Python-based network packet analysis, session search, and DFIR threat-hunting platform combining deep packet inspection with interactive timelines, metadata trends, connection graphing, and remote sensor deployment.

![WireChisel Packets Tab](./docs/screenshots/Packets_tab.png)

---

## Features

### Packet Ingestion & Dissection
- **PCAP, PCAP-NG & Gzip Support**: Binary reader supporting little/big-endian microsecond & nanosecond PCAP, PCAP-NG (`SHB`, `IDB`, `EPB`, `SPB`), and transparent `.pcap.gz`/`.pcapng.gz` decompression, preserving `linktype` (Ethernet, Raw IP, Linux SLL).
- **Encapsulation Unwrapping & IP Reassembly**: Decapsulates **802.1Q / QinQ VLANs**, **MPLS**, **GRE**, and **VXLAN** tunnels, and reassembles fragmented IPv4 datagrams during ingestion.
- **On-Demand Raw Byte Access & Storage**: Metadata is indexed in SQLite (WAL mode) or **PostgreSQL** (`WIRECHISEL_DATABASE_URL`), while raw packet bytes remain in the original capture file and are fetched via `raw_offset` and `raw_length`.
- **Background Ingestion**: Supports async background ingestion with live packet progress polling.
- **Protocol Coverage & Plugins**: Ethernet II, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP/1.1, HTTP/2, QUIC, TLS (`ClientHello` SNI/ALPN, `ServerHello` cipher/ALPN, X.509 certificate subject/issuer/SANs), SSH, NTP, FTP, SMTP, SMB2, deep ICS/OT dissectors (**Modbus/TCP**, **S7comm**, **DNP3**, **BACnet/IP**), plus auto-loaded custom Python dissectors in `data/plugins/`.
- **3-Pane Packet Inspector**: Paginated packet list, expandable protocol layer tree with **click-to-highlight byte ranges**, synchronized Hex & ASCII dump, **Copy JSON**, **analyst notes & bookmarks**, instant hover tooltips, and keyboard navigation (`Ctrl+K` to focus filter, `ArrowUp`/`ArrowDown` to step rows).

### Security & Threat Hunting
- **JA3 / JA3S / JA4 TLS Fingerprinting**: Computes MD5 JA3/JA3S and SHA-256 JA4 fingerprints from TLS handshakes (filtering GREASE values).
- **Session Auto-Tagging**: Automatically flags sessions during ingestion:
  - `internal`, `external-src`, `external-dst` (RFC1918/loopback vs. public IP classification)
  - `cleartext-http`, `non-standard-port`, `tcp-reset`
  - `high-entropy-dns` (Shannon entropy / long subdomain label detection)
  - `port-scan` (`>= 10` distinct destination ports between a host pair)
  - `beaconing-suspect` (regular inter-arrival intervals across `>= 4` repeated sessions)
  - `exfil-suspect` (asymmetric high-volume outbound transfers to external IPs)
  - `ics-ot` (Siemens S7 `102`, Modbus `502`, Red Lion Crimson `789`, Niagara Fox `1911`, EtherNet/IP `2222`/`44818`, IEC 60870-5-104 `2404`, OPC UA `4840`, GE SRTP `18245`, DNP3 `20000`, BACnet `47808`) and `ics-write` (Modbus/S7 write/control commands)
  - `metasploit-port` (port `4444` alert tag)
  - `self-signed-cert` and `expired-cert` (TLS X.509 certificate anomaly detection)
  - `ioc-match` and `rule:<name>` (IOC Watchlist & Signature Rules hits)
- **IOC Watchlist, Rules, Threat-Intel Feeds, STIX 2.1 & Webhooks (`Intel / Rules` Tab)**: Manage IP/Domain/JA3/SHA-256 watchlists and `contains` / `regex` / `hex` payload signature rules, load the one-click **Starter Threat-Hunting Pack**, sync **Abuse.ch Feodo Tracker** IPs & **SSLBL** JA3 feeds, export **STIX 2.1** bundles, configure outbound **webhooks**, and import **Suricata EVE JSON / Zeek** logs.
- **Capture-Wide Carved HTTP Artifacts**: View all extracted HTTP bodies across a capture in **Intel / Rules** (with MIME type, size, SHA-256, and download links).
- **Users, RBAC & Audit Log (`Account` Modal)**: Enable `WIRECHISEL_AUTH_ENABLED=true` for PBKDF2 password auth, signed session tokens (`admin`, `analyst`, `readonly` roles), in-browser **Account** setup/login/user management, and an **Audit Log** in **Captures**.
- **Investigation Cases, Playbooks & MITRE ATT&CK (`Cases` Tab)**: Group packets and sessions into cases, auto-map session tags to **MITRE ATT&CK / ATT&CK for ICS** techniques, run one-click **Auto-Triage Capture** or **Auto-Case on Ingest**, define custom **Case Playbooks** (`CaseRule`), **Promote to Case** from any hunt, and export enriched **Markdown Incident Reports** (including carved artifact hashes and Mermaid topology).
- **Saved Hunt Queries**: Save and reuse named packet and session hunt filters in SQLite.
- **Community ID & On-Demand TLS Decryption**: Computes standard **Community ID (`1:...`)** flow correlation hashes, tracks `encryption_status` (`Encrypted (Metadata Only)`, `Decrypted (Keylog)`, or `Cleartext`), and supports attaching an `SSLKEYLOGFILE` per capture for on-demand `tshark` decryption in Session Inspector.
- **Sequence-Aware TCP Stream Reassembly, WebSocket/HTTP2 & Redaction**: Reorders TCP segments by 32-bit sequence number, deduplicates/trims retransmissions, detects sequence gaps, decodes **RFC 6455 WebSocket** frames & **HTTP/2** frame headers, and supports toggleable **PII redaction** (`email` / `Bearer` token masking).
- **HTTP File Carving, Magic-Byte & Entropy Analysis**: Extracts HTTP request/response bodies (supporting `Content-Length` and `Transfer-Encoding: chunked`), computes **SHA-256** and **MD5** hashes, detects magic bytes (`PE/EXE`, `ELF`, `PDF`, `ZIP/Office`, `PNG`, `GZIP`), flags **`TYPE MISMATCH`** on disguised executables/archives, and calculates Shannon entropy.
- **Cleartext Credential Harvester & Strings Extractor**: Detects HTTP Basic Auth, Bearer tokens, FTP `USER`/`PASS`, SMTP `AUTH`, and PEM private key headers (`cleartext-creds` tag), with in-browser **Strings** (URLs/IPs) and **Creds** inspection inside Session Inspector.
- **Chain of Custody & Forensic Timeline**: Computes capture **SHA-256** on upload with one-click **Verify** integrity checks (`GET /api/captures/{id}/verify`), and builds a unified chronological **Forensic Timeline** per Case (embedded in Markdown reports).
- **Exports (PCAP, CSV, JSONL)**: Export filtered packets or sessions as `.pcap`, `.csv`, or `.jsonl`.

### Exploration, Mapping & Capture Management
- **Sessions & Interactive Timeline**: Time-range bar (`Start`, `End`, `Bounding`, `Interval`, duration readout), `<canvas>` histogram (`Sessions | Packets | Bytes`, `Bars | Lines`, click-and-drag brush zoom), inline **`+`** SPI accordion with one-click filter pills, **Columns ▾** visibility toggle, and **Session Inspector** (`Copy JSON`, `Copy cURL`, `Strings`, `Creds`).
- **Analytics (`Analytics` Tab)**: Capture **KPI summary cards**, **Protocol Distribution**, clickable **Top Endpoints**, multi-color stacked **Traffic Trends** chart (`service`, `protocol`, `tags`, `dst_port`, `src_ip`, `dst_ip`), and clickable **Metadata Facets**.
- **Connections & Connections Graph**: Interactive force-directed network graph (zoom/pan, resizable split panel, internal green vs. external amber nodes, byte-weighted edges, draggable nodes) paired with a bidirectional `A <-> B` connections table and traffic ratio bars.
- **Network Map (`Network Map` Tab)**: Groups assets into `/24` subnet & VLAN zones with OUI MAC vendor lookup, **offline GeoIP / ASN enrichment** (`data/geoip/*.mmdb` + built-in fallback), DHCP Option 12 hostnames, automated role classification (PLC, Server, DNS, Gateway, Workstation, External), directed service/threat arrows, draggable & renameable subnet boxes (with 6-dot drag handles), pinned node coordinates, zoom/pan, Asset & Edge Inspectors, and **PNG / JSON / GraphML / Mermaid** exports.
- **Capture Baseline Diff, Auto-Watch & Live Events (`Captures` Tab)**: Compare two captures for new IPs, ports, JA3s, and domains; auto-ingest `.pcap`/`.pcapng`/`.gz` files dropped into `data/watch/` on a background schedule (`WIRECHISEL_WATCH_INTERVAL_SEC`); receive **real-time WebSocket notifications** (`/ws/events`); run bounded live captures (`dumpcap`, `tshark`, or `tcpdump`); generate one-line Linux (`systemd`) or Windows (`Task Scheduler`) sensor installers with live heartbeat status; toggle **Legal Hold**; and schedule retention cleanup (`WIRECHISEL_RETENTION_DAYS`).

---

## Quick Start

```bash
cd pcap_viewer
pip install -r requirements.txt
python -m uvicorn backend.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

### Docker Deployment

```bash
cd pcap_viewer
docker compose up -d --build
```

Set `WIRECHISEL_SENSOR_KEY` in your environment to require `X-Sensor-Key` authentication on remote sensor uploads and heartbeats, `WIRECHISEL_AUTH_ENABLED=true` for RBAC login/audit enforcement, and `WIRECHISEL_DATABASE_URL` to use PostgreSQL instead of SQLite.

### Running Tests

```bash
cd pcap_viewer
python -m pytest -v
```

### Remote Sensor Agent

Deploy `sensor/wirechisel_sensor.py` (Python 3.10+ stdlib only, zero pip dependencies) on Linux, macOS, or Windows hosts to capture rolling chunks with `tcpdump`, `dumpcap`, or `tshark` and ship them to WireChisel:

```bash
python sensor/wirechisel_sensor.py \
  --server http://10.0.0.5:8000 \
  --interface eth0 \
  --interval 30 \
  --bpf "not port 8000" \
  --compress
```

Options:
- `--sensor-name`: Custom sensor label (defaults to hostname; shown as a badge in **Captures**).
- `--spool-dir`: Local spool directory for backpressure resilience if the server is offline (default `./wirechisel_spool`).
- `--tool`: Force `tcpdump`, `dumpcap`, or `tshark`.
- `--snaplen`: Capture snap length in bytes (`0` = full packet).
- `--once`: Run a single capture & upload cycle and exit.

---

## Filtering Guide by Tab

### 1. Packets Tab (Display Filter)
![Packets Tab](./docs/screenshots/Packets_tab.png)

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
| `tls.sni` / `tls.alpn` / `tls.cipher_suite` / `tls.cert.subject` / `tls.ja3` / `tls.ja4` | TLS handshake, cert & fingerprint metadata | `tls.ja4 contains "t12d"` |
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

### 2. Sessions Tab (Search & Timeline)
![Sessions Tab](./docs/screenshots/Sessions_tab.png)

- **Search Box (`q`)**: Case-insensitive search across `src_ip`, `dst_ip`, `service`, `protocol`, `flow_id`, and all extracted JSON metadata (tags, Community ID, DNS queries, HTTP hosts/URIs/User-Agents, TLS SNIs, JA3/JA3S hashes). Supports space-separated terms and **`!` negative filters**.
  - Examples: `example.com`, `!tcp`, `http !10.0.0.5`, `ics-write`, `metasploit-port`, `beaconing-suspect`
- **Sort Dropdown**: Order by `First Seen`, `Total Bytes`, `Packet Count`, or `Duration`.
- **Time-Range Bar & Timeline Brushing**:
  - Click and drag across the timeline `<canvas>` to zoom into a specific time window.
  - Switch between `Sessions`, `Packets`, and `Bytes` metrics, or `Bars` and `Lines` chart styles.
  - Use `Start` / `End` inputs with `Apply` or click `Reset` to clear the time window.
- **Inline `+` Accordion**: Click `+` on any session row to expand its SPI fields and click the inline `+` pill next to any value (e.g. a JA3 hash or SNI) to filter Sessions by that value.


---

### 3. Analytics Tab (KPIs, Trends & Metadata Facets)
![Analytics Tab](./docs/screenshots/Analytics_tab.png)

- Displays capture **KPI summary cards** (Total Packets, Total Sessions, Total Volume, Protocols), **Protocol Distribution**, and clickable **Top Endpoints**.
- Use the top search box to narrow the session set (same `q` syntax as the **Sessions** tab) and honor any active time window.
- Use the **Trend** field selector (`Service`, `Protocol`, `Tags`, `Dst Port`, `Src IP`, `Dst IP`) to view stacked time-series trends.
- Click any value inside a field card (e.g., a `tls_ja3` hash, `http_hosts` entry, `dst_port`, or `tags` value) to jump straight to the **Sessions** tab filtered by that value.


---

### 4. Intel / Rules Tab
![Intel / Rules Tab](./docs/screenshots/Intel_tab.png)

- Click **Load Starter Pack** to seed built-in threat-hunting signature rules and case playbooks, use **Sync Feodo IPs** / **Sync SSLBL JA3** to pull Abuse.ch threat feeds, or add custom **IOCs** (`ip`, `domain`, `ja3`, `sha256`) and **Signature Rules** (`contains`, `regex`, `hex`).
- Click **Scan Active Capture** to tag matching sessions with `ioc-match` and `rule:<name>`, then filter by those tags in **Sessions** or **Analytics**.
- Inspect the **Carved HTTP Artifacts** table at the bottom for all extracted files and SHA-256 hashes in the active capture.



---

### 5. Connections Tab & Graph
![Connections Tab](./docs/screenshots/Connections_tab.png)

- **Search Box**: Filter host pairs by IP address, protocol, or service, including **`!` negative filters** (e.g. `10.0.0.10`, `TLS`, `!DNS`).
- **Sort Dropdown**: Sort conversations by `Total Bytes`, `Total Packets`, `Session Count`, or `Duration`.
- **Connections Graph**: Use **`+`**, **`-`**, **`Reset`**, mouse-wheel zoom, and background drag-pan to explore dense graphs. Drag the splitter bar between the graph and table to resize both panels dynamically. Click any node (green = internal, amber = external) to filter the table to that host.
- **Row Actions**: Click **Packets** to jump to the **Packets** tab filtered to `(ip.src == A && ip.dst == B) || (ip.src == B && ip.dst == A)`, or **Sessions** to view flows involving Address A.


---

### 6. Network Map Tab
![Network Map Tab](./docs/screenshots/NetMap_tab.png)

- **Filter & Toggles**: Filter by IP/service/tag, choose a specific `Service`, toggle `Threats Only`, toggle `Subnet Zones`, or click `Reset Layout`.
- **Interactive Canvas**:
  - Scroll to zoom, drag background to pan, drag any node to pin its coordinates.
  - Grab the **6-dot drag handle (`⋮⋮`)** on any subnet/zone header to move the subnet box and its assets together, or click the header to give the subnet a custom name.
  - Click any **node** to inspect MAC/OUI vendor, hostnames, role, VLANs, sensors, and tags (or override its label/role), or click any **directed arrow** to inspect the link's services, ports, and volume.
- **Exports**: Download the map as **PNG**, **JSON**, **GraphML** (Gephi/yEd), or **Mermaid** (`flowchart LR`).


---

### 7. Cases Tab
![Cases Tab](./docs/screenshots/Cases_tab.png)

- Create investigation cases manually, click **`+ Case`** in Packet Details or Session Inspector, or click **Promote to Case** from any active Packet/Session hunt.
- Click **Auto-Triage Capture** (or enable **Auto-Case on Ingest** in **Captures**) to automatically group high-severity alerts (`ics-write`, `metasploit-port`, `ioc-match`, `beaconing-suspect`, `exfil-suspect`, `port-scan`) and custom **Case Playbooks** into cases with **MITRE ATT&CK** mappings.
- Click **Export Markdown Report** to download an enriched incident report containing evidence summaries, carved HTTP artifact SHA-256/MD5 hashes, and an embedded Mermaid network topology diagram.


---

### 8. Captures Tab
![Captures Tab](./docs/screenshots/Captures_tab.png)

- Upload `.pcap`/`.pcapng`/`.gz`, scan `data/watch/`, run live captures, compare two captures with **Capture Baseline Diff**, verify capture SHA-256 integrity, toggle **Legal Hold**, review the **Recent Audit Log**, or use **Deploy Remote Sensor** to generate Linux/Windows one-line installers and monitor connected sensor heartbeats.


