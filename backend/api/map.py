import html
import ipaddress
import json
from typing import Any, Optional
from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.ingest.decoder import classify_ip
from backend.ingest.geoip import lookup_geoip
from backend.ingest.oui import lookup_oui
from backend.ingest.sessions import ICS_OT_SERVICES
from backend.models import Capture, MapNodeMeta, MapZoneMeta, Session

router = APIRouter(prefix="/api/map", tags=["map"])

HIGH_RISK_TAGS = {
    "metasploit-port",
    "ics-write",
    "ioc-match",
    "beaconing-suspect",
    "exfil-suspect",
    "port-scan",
}
WARN_TAGS = {"non-standard-port", "high-entropy-dns", "tcp-reset"}


def _zone_for_ip(ip_str: str) -> str:
    scope = classify_ip(ip_str)
    if scope != "internal":
        return "External / Internet"
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version == 4:
            net = ipaddress.ip_network(f"{ip_str}/24", strict=False)
            return str(net)
        return "IPv6 Internal"
    except ValueError:
        return "Internal"


def _infer_role(node: dict[str, Any]) -> str:
    if node.get("role_override"):
        return node["role_override"]
    services = node["services"]
    dst_ports = node["server_ports"]
    if node["scope"] != "internal":
        return "external"
    if services & ICS_OT_SERVICES or dst_ports & {102, 502, 789, 1911, 2222, 2404, 4840, 18245, 20000, 44818, 47808}:
        return "ics_plc"
    if 53 in dst_ports or 5353 in dst_ports:
        return "dns_server"
    if len(node["macs"]) == 1 and node["routed_external_ips"] >= 2:
        return "gateway"
    if dst_ports & {80, 443, 8080, 8443, 22, 3389, 445, 389, 636, 88, 3306, 5432}:
        return "server"
    if node["inbound_sessions"] > node["outbound_sessions"] and node["inbound_sessions"] >= 2:
        return "server"
    return "workstation"


@router.get("")
def get_network_map(
    capture_id: Optional[int] = None,
    service: Optional[str] = None,
    threat_only: bool = Query(default=False),
    q: Optional[str] = None,
    db: DbSession = Depends(get_db),
):
    cap_sensors = {
        c.id: c.sensor_name
        for c in db.query(Capture.id, Capture.sensor_name).all()
        if c.sensor_name
    }

    query = db.query(Session).filter(Session.src_ip.isnot(None), Session.dst_ip.isnot(None))
    if capture_id is not None:
        query = query.filter(Session.capture_id == capture_id)
    if service:
        query = query.filter(Session.service == service.upper())

    sessions = query.all()
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str], dict[str, Any]] = {}

    def ensure_node(ip: str) -> dict[str, Any]:
        if ip not in nodes:
            nodes[ip] = {
                "ip": ip,
                "scope": classify_ip(ip),
                "zone": _zone_for_ip(ip),
                "macs": set(),
                "vendors": set(),
                "hostnames": set(),
                "services": set(),
                "vlans": set(),
                "sensors": set(),
                "tags": set(),
                "server_ports": set(),
                "outbound_sessions": 0,
                "inbound_sessions": 0,
                "routed_external_ips": 0,
                "bytes": 0,
                "packets": 0,
            }
        return nodes[ip]

    for s in sessions:
        meta = s.metadata_json or {}
        tags = set(meta.get("tags", []))
        if threat_only and not (tags & HIGH_RISK_TAGS or tags & WARN_TAGS or any(t.startswith("rule:") for t in tags)):
            continue

        if q and q.strip():
            term = q.strip().lower()
            hay = f"{s.src_ip} {s.dst_ip} {s.service or ''} {s.protocol} {' '.join(tags)}".lower()
            if term not in hay:
                continue

        src_n = ensure_node(s.src_ip)
        dst_n = ensure_node(s.dst_ip)

        src_n["outbound_sessions"] += 1
        dst_n["inbound_sessions"] += 1
        src_n["bytes"] += s.byte_count
        dst_n["bytes"] += s.byte_count
        src_n["packets"] += s.packet_count
        dst_n["packets"] += s.packet_count

        if s.dst_port is not None:
            dst_n["server_ports"].add(s.dst_port)
        if s.service:
            src_n["services"].add(s.service)
            dst_n["services"].add(s.service)

        for vid in meta.get("vlan_ids", []):
            src_n["vlans"].add(vid)
            dst_n["vlans"].add(vid)

        sensor = cap_sensors.get(s.capture_id)
        if sensor:
            src_n["sensors"].add(sensor)
            dst_n["sensors"].add(sensor)

        if meta.get("src_mac"):
            src_n["macs"].add(meta["src_mac"])
            v = lookup_oui(meta["src_mac"])
            if v:
                src_n["vendors"].add(v)
        if meta.get("dst_mac"):
            dst_n["macs"].add(meta["dst_mac"])
            v = lookup_oui(meta["dst_mac"])
            if v:
                dst_n["vendors"].add(v)

        for hn in meta.get("dhcp_hostnames", []):
            src_n["hostnames"].add(hn)
        for hn in meta.get("http_hosts", []) + meta.get("tls_snis", []):
            dst_n["hostnames"].add(hn)
        if meta.get("dns_queries") and meta.get("dns_answers"):
            for ans_ip in meta["dns_answers"]:
                if ans_ip in nodes:
                    for qname in meta["dns_queries"]:
                        nodes[ans_ip]["hostnames"].add(qname)

        if dst_n["scope"] != "internal" and src_n["scope"] == "internal":
            dst_n["routed_external_ips"] += 1

        src_n["tags"].update(tags)
        dst_n["tags"].update(tags)

        ekey = (s.src_ip, s.dst_ip)
        edge = edges.get(ekey)
        if edge is None:
            edge = {
                "source": s.src_ip,
                "target": s.dst_ip,
                "sessions": 0,
                "packets": 0,
                "bytes": 0,
                "services": set(),
                "ports": set(),
                "tags": set(),
            }
            edges[ekey] = edge
        edge["sessions"] += 1
        edge["packets"] += s.packet_count
        edge["bytes"] += s.byte_count
        if s.service:
            edge["services"].add(s.service)
        if s.dst_port is not None:
            edge["ports"].add(s.dst_port)
        edge["tags"].update(tags)

    saved_meta = {m.ip: m for m in db.query(MapNodeMeta).all()}

    out_nodes = []
    zones_map: dict[str, dict[str, Any]] = {}
    for ip, n in nodes.items():
        saved = saved_meta.get(ip)
        n["role_override"] = saved.role_override if saved else None
        role = _infer_role(n)
        tags = sorted(n["tags"])
        risk = "normal"
        if any(t in HIGH_RISK_TAGS or t.startswith("rule:") for t in tags):
            risk = "alert"
        elif any(t in WARN_TAGS for t in tags):
            risk = "warn"

        hostnames = sorted(n["hostnames"])
        label = (saved.custom_label if saved and saved.custom_label else None) or (hostnames[0] if hostnames else ip)
        zone_id = n["zone"]
        if zone_id not in zones_map:
            zones_map[zone_id] = {"id": zone_id, "vlans": set(), "node_count": 0}
        zones_map[zone_id]["vlans"].update(n["vlans"])
        zones_map[zone_id]["node_count"] += 1

        out_nodes.append(
            {
                "ip": ip,
                "label": label,
                "custom_label": saved.custom_label if saved else None,
                "role": role,
                "scope": n["scope"],
                "geo": lookup_geoip(ip) if n["scope"] == "external" else None,
                "zone": zone_id,
                "risk": risk,
                "macs": sorted(n["macs"]),
                "vendors": sorted(n["vendors"]),
                "hostnames": hostnames,
                "services": sorted(n["services"]),
                "vlans": sorted(n["vlans"]),
                "sensors": sorted(n["sensors"]),
                "tags": tags,
                "bytes": n["bytes"],
                "packets": n["packets"],
                "outbound_sessions": n["outbound_sessions"],
                "inbound_sessions": n["inbound_sessions"],
                "x": saved.x if saved and saved.pinned else None,
                "y": saved.y if saved and saved.pinned else None,
                "pinned": bool(saved and saved.pinned),
            }
        )

    out_edges = []
    for e in edges.values():
        etags = sorted(e["tags"])
        erisk = "normal"
        if any(t in HIGH_RISK_TAGS or t.startswith("rule:") for t in etags):
            erisk = "alert"
        elif any(t in WARN_TAGS for t in etags):
            erisk = "warn"
        out_edges.append(
            {
                "source": e["source"],
                "target": e["target"],
                "sessions": e["sessions"],
                "packets": e["packets"],
                "bytes": e["bytes"],
                "services": sorted(e["services"]),
                "ports": sorted(e["ports"])[:10],
                "tags": etags,
                "risk": erisk,
            }
        )

    saved_zones = {z.zone_id: z for z in db.query(MapZoneMeta).all()}
    out_zones = [
        {
            "id": z["id"],
            "label": (
                f"{saved_zones[z['id']].custom_label} ({z['id']})"
                if z["id"] in saved_zones and saved_zones[z["id"]].custom_label
                else z["id"]
            ),
            "custom_label": saved_zones[z["id"]].custom_label if z["id"] in saved_zones else None,
            "x": saved_zones[z["id"]].x if z["id"] in saved_zones and saved_zones[z["id"]].pinned else None,
            "y": saved_zones[z["id"]].y if z["id"] in saved_zones and saved_zones[z["id"]].pinned else None,
            "pinned": bool(z["id"] in saved_zones and saved_zones[z["id"]].pinned),
            "vlans": sorted(z["vlans"]),
            "node_count": z["node_count"],
        }
        for z in sorted(zones_map.values(), key=lambda z: (z["id"] == "External / Internet", z["id"]))
    ]
    return {"zones": out_zones, "nodes": out_nodes, "edges": out_edges}


class MapNodeIn(BaseModel):
    ip: str
    custom_label: Optional[str] = None
    role_override: Optional[str] = None
    x: Optional[float] = None
    y: Optional[float] = None
    pinned: bool = False


@router.post("/node")
def save_map_node(item: MapNodeIn, db: DbSession = Depends(get_db)):
    row = db.query(MapNodeMeta).filter(MapNodeMeta.ip == item.ip).first()
    if not row:
        row = MapNodeMeta(ip=item.ip)
        db.add(row)
    if item.custom_label is not None:
        row.custom_label = item.custom_label.strip() or None
    if item.role_override is not None:
        row.role_override = item.role_override.strip() or None
    if item.x is not None and item.y is not None:
        row.x = item.x
        row.y = item.y
        row.pinned = item.pinned
    elif not item.pinned:
        row.pinned = False
    db.commit()
    db.refresh(row)
    return {"ip": row.ip, "custom_label": row.custom_label, "role_override": row.role_override, "x": row.x, "y": row.y, "pinned": row.pinned}


@router.delete("/layout", status_code=204)
def reset_map_layout(db: DbSession = Depends(get_db)):
    db.query(MapNodeMeta).update({MapNodeMeta.pinned: False, MapNodeMeta.x: None, MapNodeMeta.y: None})
    db.query(MapZoneMeta).update({MapZoneMeta.pinned: False, MapZoneMeta.x: None, MapZoneMeta.y: None})
    db.commit()
    return None


class MapZoneIn(BaseModel):
    zone_id: str
    custom_label: Optional[str] = None
    x: Optional[float] = None
    y: Optional[float] = None
    pinned: Optional[bool] = None


@router.post("/zone")
def save_map_zone(item: MapZoneIn, db: DbSession = Depends(get_db)):
    row = db.query(MapZoneMeta).filter(MapZoneMeta.zone_id == item.zone_id).first()
    if not row:
        row = MapZoneMeta(zone_id=item.zone_id)
        db.add(row)
    if item.custom_label is not None:
        row.custom_label = item.custom_label.strip() or None
    if item.x is not None and item.y is not None:
        row.x = item.x
        row.y = item.y
        row.pinned = True if item.pinned is None else item.pinned
    elif item.pinned is False:
        row.pinned = False
    db.commit()
    db.refresh(row)
    return {"zone_id": row.zone_id, "custom_label": row.custom_label, "x": row.x, "y": row.y, "pinned": row.pinned}


@router.get("/export")
def export_network_map(
    format: str = Query(default="json", pattern="^(json|graphml|mermaid)$"),
    capture_id: Optional[int] = None,
    service: Optional[str] = None,
    threat_only: bool = Query(default=False),
    q: Optional[str] = None,
    db: DbSession = Depends(get_db),
):
    data = get_network_map(capture_id=capture_id, service=service, threat_only=threat_only, q=q, db=db)

    if format == "json":
        return Response(
            content=json.dumps(data, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="network_map.json"'},
        )

    if format == "mermaid":
        def _mid(ip: str) -> str:
            return "n_" + "".join(ch if ch.isalnum() else "_" for ch in ip)

        lines = ["flowchart LR"]
        by_zone: dict[str, list[dict[str, Any]]] = {}
        for n in data["nodes"]:
            by_zone.setdefault(n["zone"], []).append(n)
        for idx, (zone_name, znodes) in enumerate(by_zone.items()):
            lines.append(f'  subgraph z_{idx}["{zone_name}"]')
            for n in znodes:
                lbl = f"{n['label']} ({n['role']})"
                lines.append(f'    {_mid(n["ip"])}["{lbl}"]')
            lines.append("  end")
        for e in data["edges"]:
            svc = ", ".join(e["services"]) or f"{e['packets']} pkts"
            lines.append(f'  {_mid(e["source"])} -->|"{svc}"| {_mid(e["target"])}')
        return Response(
            content="\n".join(lines),
            media_type="text/markdown",
            headers={"Content-Disposition": 'attachment; filename="network_map.mmd"'},
        )

    # GraphML
    xml_lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
        '  <key id="label" for="node" attr.name="label" attr.type="string"/>',
        '  <key id="role" for="node" attr.name="role" attr.type="string"/>',
        '  <key id="zone" for="node" attr.name="zone" attr.type="string"/>',
        '  <key id="risk" for="node" attr.name="risk" attr.type="string"/>',
        '  <key id="vendors" for="node" attr.name="vendors" attr.type="string"/>',
        '  <key id="services" for="edge" attr.name="services" attr.type="string"/>',
        '  <key id="bytes" for="edge" attr.name="bytes" attr.type="long"/>',
        '  <graph id="WireChiselMap" edgedefault="directed">',
    ]
    for n in data["nodes"]:
        nid = html.escape(n["ip"])
        xml_lines.append(f'    <node id="{nid}">')
        xml_lines.append(f'      <data key="label">{html.escape(n["label"])}</data>')
        xml_lines.append(f'      <data key="role">{html.escape(n["role"])}</data>')
        xml_lines.append(f'      <data key="zone">{html.escape(n["zone"])}</data>')
        xml_lines.append(f'      <data key="risk">{html.escape(n["risk"])}</data>')
        xml_lines.append(f'      <data key="vendors">{html.escape(", ".join(n["vendors"]))}</data>')
        xml_lines.append("    </node>")
    for idx, e in enumerate(data["edges"]):
        xml_lines.append(f'    <edge id="e{idx}" source="{html.escape(e["source"])}" target="{html.escape(e["target"])}">')
        xml_lines.append(f'      <data key="services">{html.escape(", ".join(e["services"]))}</data>')
        xml_lines.append(f'      <data key="bytes">{e["bytes"]}</data>')
        xml_lines.append("    </edge>")
    xml_lines.extend(["  </graph>", "</graphml>"])
    return Response(
        content="\n".join(xml_lines),
        media_type="application/xml",
        headers={"Content-Disposition": 'attachment; filename="network_map.graphml"'},
    )
