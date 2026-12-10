from datetime import datetime, timezone
import hmac
from pathlib import Path
import re
import shlex
import shutil
import subprocess
from typing import Optional
import uuid
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend import config as app_config
from backend.config import BASE_DIR, CAPTURES_DIR, DATA_DIR
from backend.database import get_db
from backend.ingest.reader import detect_format
from backend.ingest.sessions import ingest_capture
from backend.models import Capture, SensorHeartbeat

router = APIRouter(prefix="/api/live", tags=["live"])

WATCH_DIR = DATA_DIR / "watch"
WATCH_DIR.mkdir(parents=True, exist_ok=True)


def _find_capture_tool() -> tuple[str, str] | None:
    for name in ("dumpcap", "tshark", "tcpdump"):
        found = shutil.which(name)
        if found:
            return found, name
    for candidate, kind in (
        (r"C:\Program Files\Wireshark\dumpcap.exe", "dumpcap"),
        (r"C:\Program Files\Wireshark\tshark.exe", "tshark"),
    ):
        if Path(candidate).exists():
            return candidate, kind
    return None


@router.get("/watch")
def watch_status(db: DbSession = Depends(get_db)):
    files = []
    for p in sorted(WATCH_DIR.iterdir()):
        if p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap"):
            files.append({"filename": p.name, "size": p.stat().st_size})
    return {"watch_dir": str(WATCH_DIR), "pending_files": files}


@router.post("/watch/scan")
def scan_watch_folder(db: DbSession = Depends(get_db)):
    ingested = []
    errors = []
    for p in sorted(WATCH_DIR.iterdir()):
        if not (p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap")):
            continue
        try:
            fmt = detect_format(str(p))
            dest = CAPTURES_DIR / f"{uuid.uuid4().hex}_{p.name}"
            shutil.move(str(p), str(dest))
            cap = Capture(
                filename=p.name,
                file_path=str(dest),
                file_size=dest.stat().st_size,
                file_format=fmt,
                status="pending",
            )
            db.add(cap)
            db.commit()
            db.refresh(cap)
            ingest_capture(db, cap.id)
            ingested.append({"id": cap.id, "filename": cap.filename})
        except Exception as exc:
            errors.append({"filename": p.name, "error": str(exc)})
    return {"ingested": ingested, "errors": errors}


@router.get("/interfaces")
def list_interfaces():
    found = _find_capture_tool()
    if not found:
        return {
            "available": False,
            "tool": None,
            "interfaces": [],
            "message": "Install Wireshark/Npcap (dumpcap/tshark) or tcpdump to enable live interface capture.",
        }
    tool, kind = found
    try:
        out = subprocess.check_output([tool, "-D"], text=True, timeout=5)
        ifaces = [line.strip() for line in out.splitlines() if line.strip()]
        return {"available": True, "tool": kind, "interfaces": ifaces, "message": "Ready"}
    except Exception as exc:
        return {"available": False, "tool": kind, "interfaces": [], "message": str(exc)}


class LiveCaptureIn(BaseModel):
    interface: str = "1"
    duration_sec: int = 5
    bpf_filter: Optional[str] = None
    snaplen: int = 0
    ring_files: int = 0
    ring_filesize_kb: int = 0


def _build_capture_command(tool: str, kind: str, req: LiveCaptureIn, dest: Path, dur: int) -> list[str]:
    if kind == "tcpdump":
        cmd = [tool, "-i", req.interface, "-G", str(dur), "-W", "1", "-w", str(dest)]
        if req.snaplen > 0:
            cmd.extend(["-s", str(req.snaplen)])
        if req.bpf_filter and req.bpf_filter.strip():
            cmd.extend(shlex.split(req.bpf_filter.strip()))
        return cmd

    cmd = [tool, "-i", req.interface, "-a", f"duration:{dur}", "-w", str(dest)]
    if req.bpf_filter and req.bpf_filter.strip():
        cmd.extend(["-f", req.bpf_filter.strip()])
    if req.snaplen > 0:
        cmd.extend(["-s", str(req.snaplen)])
    if req.ring_files > 1 and req.ring_filesize_kb > 0:
        cmd.extend(["-b", f"filesize:{req.ring_filesize_kb}", "-b", f"files:{req.ring_files}"])
    return cmd


@router.post("/capture")
def run_live_capture(req: LiveCaptureIn, db: DbSession = Depends(get_db)):
    found = _find_capture_tool()
    if not found:
        raise HTTPException(status_code=501, detail="dumpcap, tshark, or tcpdump not installed on this system")
    tool, kind = found
    dur = max(1, min(60, req.duration_sec))
    ext = "pcap" if kind == "tcpdump" else "pcapng"
    filename = f"live_{uuid.uuid4().hex[:8]}.{ext}"
    dest = CAPTURES_DIR / filename
    cmd = _build_capture_command(tool, kind, req, dest, dur)

    stderr_text = ""
    try:
        proc = subprocess.run(cmd, check=True, timeout=dur + 10, capture_output=True, text=True)
        stderr_text = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        if not dest.exists() or dest.stat().st_size == 0:
            raise HTTPException(status_code=500, detail="Live capture timed out with no packets") from exc
        stderr_text = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    except subprocess.CalledProcessError as exc:
        raise HTTPException(status_code=500, detail=exc.stderr or str(exc)) from exc

    dropped = 0
    m = re.search(r"(\d+)\s+packets?\s+dropped", stderr_text, re.IGNORECASE)
    if m:
        dropped = int(m.group(1))

    cap = Capture(
        filename=filename,
        file_path=str(dest),
        file_size=dest.stat().st_size,
        file_format=ext,
        status="pending",
    )
    db.add(cap)
    db.commit()
    db.refresh(cap)
    ingest_capture(db, cap.id)
    db.refresh(cap)
    return {
        "id": cap.id,
        "filename": cap.filename,
        "packet_count": cap.packet_count,
        "session_count": cap.session_count,
        "packets_dropped": dropped,
    }


@router.get("/sensor/script")
def download_sensor_script():
    script_path = BASE_DIR / "sensor" / "packetscope_sensor.py"
    if not script_path.exists():
        raise HTTPException(status_code=404, detail="Sensor script not found")
    return Response(
        content=script_path.read_text(encoding="utf-8"),
        media_type="text/x-python",
        headers={"Content-Disposition": 'attachment; filename="packetscope_sensor.py"'},
    )


@router.get("/sensor/installer")
def download_sensor_installer(
    os_target: str = Query(default="linux", alias="os", pattern="^(linux|windows)$"),
    server_url: str = Query(default="http://127.0.0.1:8000"),
    sensor_name: str = Query(default="sensor-01"),
    interface: str = Query(default="eth0"),
    interval: int = Query(default=30, ge=5, le=3600),
    bpf: Optional[str] = Query(default=None),
    api_key: Optional[str] = Query(default=None),
    compress: bool = Query(default=True),
):
    srv = server_url.rstrip("/")
    if os_target == "windows":
        extra_args = []
        if bpf and bpf.strip():
            extra_args.append(f'--bpf "{bpf.strip()}"')
        if api_key and api_key.strip():
            extra_args.append(f'--api-key "{api_key.strip()}"')
        if compress:
            extra_args.append("--compress")
        arg_str = " ".join(extra_args)
        ps1 = f"""$ErrorActionPreference = 'Stop'
$InstallDir = 'C:\\ProgramData\\PacketScope'
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$ScriptPath = Join-Path $InstallDir 'packetscope_sensor.py'
Invoke-WebRequest -Uri '{srv}/api/live/sensor/script' -OutFile $ScriptPath -UseBasicParsing
$Py = (Get-Command python).Source
$Args = "`"$ScriptPath`" --server `"{srv}`" --sensor-name `"{sensor_name}`" --interface `"{interface}`" --interval {interval} --spool-dir `"$InstallDir\\spool`" {arg_str}"
$Action = New-ScheduledTaskAction -Execute $Py -Argument $Args
$Trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'PacketScopeSensor' -Action $Action -Trigger $Trigger -Force | Out-Null
Start-ScheduledTask -TaskName 'PacketScopeSensor'
Write-Host "PacketScope sensor '{sensor_name}' installed and started."
"""
        return Response(
            content=ps1,
            media_type="text/plain",
            headers={"Content-Disposition": 'attachment; filename="install_sensor.ps1"'},
        )

    bpf_flag = f"--bpf {shlex.quote(bpf.strip())}" if bpf and bpf.strip() else ""
    key_flag = f"--api-key {shlex.quote(api_key.strip())}" if api_key and api_key.strip() else ""
    comp_flag = "--compress" if compress else ""
    exec_flags = " ".join(x for x in [bpf_flag, key_flag, comp_flag] if x)

    sh = f"""#!/usr/bin/env bash
set -euo pipefail
INSTALL_DIR="/opt/packetscope"
mkdir -p "$INSTALL_DIR/spool"
curl -fsSL {shlex.quote(srv + "/api/live/sensor/script")} -o "$INSTALL_DIR/packetscope_sensor.py"
chmod +x "$INSTALL_DIR/packetscope_sensor.py"

cat >/etc/systemd/system/packetscope-sensor.service <<EOF
[Unit]
Description=PacketScope Remote Sensor ({sensor_name})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env python3 $INSTALL_DIR/packetscope_sensor.py --server {shlex.quote(srv)} --sensor-name {shlex.quote(sensor_name)} --interface {shlex.quote(interface)} --interval {interval} --spool-dir $INSTALL_DIR/spool {exec_flags}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now packetscope-sensor.service
echo "PacketScope sensor '{sensor_name}' installed and started."
"""
    return Response(
        content=sh,
        media_type="text/x-shellscript",
        headers={"Content-Disposition": 'attachment; filename="install_sensor.sh"'},
    )


class HeartbeatIn(BaseModel):
    sensor_name: str
    hostname: str = ""
    os_name: str = ""
    interface: str = ""
    tool: str = ""
    spool_pending: int = 0


@router.post("/sensor/heartbeat")
def sensor_heartbeat(
    hb: HeartbeatIn,
    x_sensor_key: str | None = Header(default=None),
    db: DbSession = Depends(get_db),
):
    if app_config.SENSOR_API_KEY:
        if not x_sensor_key or not hmac.compare_digest(x_sensor_key, app_config.SENSOR_API_KEY):
            raise HTTPException(status_code=401, detail="Invalid or missing X-Sensor-Key")
    row = db.query(SensorHeartbeat).filter(SensorHeartbeat.sensor_name == hb.sensor_name).first()
    now = datetime.now(timezone.utc)
    if not row:
        row = SensorHeartbeat(sensor_name=hb.sensor_name)
        db.add(row)
    row.hostname = hb.hostname
    row.os_name = hb.os_name
    row.interface = hb.interface
    row.tool = hb.tool
    row.spool_pending = hb.spool_pending
    row.last_seen = now
    db.commit()
    return {"status": "ok", "sensor_name": hb.sensor_name, "last_seen": now.isoformat()}


@router.get("/sensors")
def list_sensors(db: DbSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    rows = db.query(SensorHeartbeat).order_by(SensorHeartbeat.last_seen.desc()).all()
    out = []
    for r in rows:
        last_seen = r.last_seen if r.last_seen.tzinfo else r.last_seen.replace(tzinfo=timezone.utc)
        age = (now - last_seen).total_seconds()
        out.append(
            {
                "sensor_name": r.sensor_name,
                "hostname": r.hostname,
                "os_name": r.os_name,
                "interface": r.interface,
                "tool": r.tool,
                "spool_pending": r.spool_pending,
                "last_seen": last_seen.isoformat(),
                "online": age <= 120,
            }
        )
    return out
