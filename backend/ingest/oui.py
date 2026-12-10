from typing import Optional

# Compact offline OUI prefix -> vendor table covering common enterprise, virtual, and ICS/OT hardware
OUI_PREFIXES: dict[str, str] = {
    "00:00:0c": "Cisco",
    "00:01:42": "Cisco",
    "00:1a:a1": "Cisco",
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:05:69": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "00:15:5d": "Microsoft Hyper-V",
    "00:1b:21": "Intel",
    "00:1e:67": "Intel",
    "3c:fd:fe": "Intel",
    "00:14:22": "Dell",
    "18:03:73": "Dell",
    "f8:bc:12": "Dell",
    "00:17:a4": "Hewlett Packard",
    "3c:d9:2b": "Hewlett Packard",
    "00:0e:8c": "Siemens",
    "00:1b:1b": "Siemens",
    "08:00:06": "Siemens",
    "20:87:56": "Siemens",
    "00:00:bc": "Rockwell Automation",
    "00:1d:9c": "Rockwell Automation",
    "e4:90:69": "Rockwell Automation",
    "00:80:f4": "Schneider Electric",
    "00:00:54": "Schneider Electric",
    "00:90:e8": "Moxa",
    "00:40:84": "Honeywell",
    "00:09:91": "GE Fanuc",
    "00:0c:42": "MikroTik",
    "24:a4:3c": "Ubiquiti",
    "78:8a:20": "Ubiquiti",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "00:17:f2": "Apple",
    "f0:18:98": "Apple",
    "00:09:0f": "Fortinet",
    "00:1b:17": "Palo Alto Networks",
    "00:10:db": "Juniper",
}


def lookup_oui(mac: Optional[str]) -> Optional[str]:
    if not mac or len(mac) < 8:
        return None
    prefix = mac[:8].lower()
    return OUI_PREFIXES.get(prefix)
