import ipaddress
import os
from pathlib import Path
from typing import Any, Optional

from backend.config import DATA_DIR

GEOIP_DIR = Path(os.environ.get("WIRECHISEL_GEOIP_DIR", str(DATA_DIR / "geoip")))
GEOIP_DIR.mkdir(parents=True, exist_ok=True)

_WELL_KNOWN_NETS: list[tuple[ipaddress.IPv4Network, dict[str, Any]]] = [
    (ipaddress.ip_network("8.8.8.0/24"), {"country": "US", "asn": "AS15169", "org": "Google LLC"}),
    (ipaddress.ip_network("8.8.4.0/24"), {"country": "US", "asn": "AS15169", "org": "Google LLC"}),
    (ipaddress.ip_network("1.1.1.0/24"), {"country": "US", "asn": "AS13335", "org": "Cloudflare, Inc."}),
    (ipaddress.ip_network("1.0.0.0/24"), {"country": "AU", "asn": "AS13335", "org": "Cloudflare, Inc."}),
    (ipaddress.ip_network("9.9.9.0/24"), {"country": "US", "asn": "AS19281", "org": "Quad9"}),
    (ipaddress.ip_network("93.184.216.0/24"), {"country": "US", "asn": "AS15133", "org": "Edgecast / Example"}),
]

_CITY_READER = None
_ASN_READER = None
_READERS_INIT = False


def _init_readers() -> None:
    global _CITY_READER, _ASN_READER, _READERS_INIT
    if _READERS_INIT:
        return
    _READERS_INIT = True
    try:
        import geoip2.database  # type: ignore
    except ImportError:
        return
    for name in ("GeoLite2-City.mmdb", "GeoLite2-Country.mmdb"):
        p = GEOIP_DIR / name
        if p.exists():
            try:
                _CITY_READER = geoip2.database.Reader(str(p))
                break
            except Exception:
                pass
    asn_p = GEOIP_DIR / "GeoLite2-ASN.mmdb"
    if asn_p.exists():
        try:
            _ASN_READER = geoip2.database.Reader(str(asn_p))
        except Exception:
            pass


def lookup_geoip(ip_str: Optional[str]) -> Optional[dict[str, Any]]:
    if not ip_str:
        return None
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
        return None

    _init_readers()
    info: dict[str, Any] = {}
    if _CITY_READER is not None:
        try:
            r = _CITY_READER.city(ip_str) if hasattr(_CITY_READER, "city") else _CITY_READER.country(ip_str)
            if r.country.iso_code:
                info["country"] = r.country.iso_code
        except Exception:
            pass
    if _ASN_READER is not None:
        try:
            a = _ASN_READER.asn(ip_str)
            if a.autonomous_system_number:
                info["asn"] = f"AS{a.autonomous_system_number}"
            if a.autonomous_system_organization:
                info["org"] = a.autonomous_system_organization
        except Exception:
            pass

    if info:
        return info

    if addr.version == 4:
        for net, meta in _WELL_KNOWN_NETS:
            if addr in net:
                return dict(meta)
    return None
