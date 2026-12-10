#!/usr/bin/env python3
"""PacketScope Remote Sensor Agent.

Captures network traffic in rolling intervals using tcpdump, dumpcap, or tshark,
spools captures locally for backpressure resilience, and ships them to a
central PacketScope server.

Zero third-party dependencies required (Python 3.10+ stdlib only).

Example:
    python packetscope_sensor.py \
        --server http://10.0.0.5:8000 \
        --interface eth0 \
        --interval 30 \
        --bpf "not port 8000" \
        --compress
"""

import argparse
from datetime import datetime, timezone
import gzip
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


_RUNNING = True


def _handle_signal(_signum, _frame):
    global _RUNNING
    _RUNNING = False


def find_capture_tool(preferred: str | None = None) -> tuple[str, str]:
    candidates = [preferred] if preferred else ["dumpcap", "tshark", "tcpdump"]
    for name in candidates:
        if not name:
            continue
        found = shutil.which(name)
        if found:
            return found, Path(found).stem.lower()
    for win_path, kind in (
        (r"C:\Program Files\Wireshark\dumpcap.exe", "dumpcap"),
        (r"C:\Program Files\Wireshark\tshark.exe", "tshark"),
    ):
        if Path(win_path).exists() and (preferred is None or preferred == kind):
            return win_path, kind
    raise RuntimeError("No capture tool found (install tcpdump, dumpcap, or tshark).")


def build_capture_command(
    tool: str,
    kind: str,
    interface: str,
    interval: int,
    out_path: Path,
    bpf: str | None = None,
    snaplen: int = 0,
) -> list[str]:
    if kind == "tcpdump":
        cmd = [tool, "-i", interface, "-G", str(interval), "-W", "1", "-w", str(out_path)]
        if snaplen > 0:
            cmd.extend(["-s", str(snaplen)])
        if bpf and bpf.strip():
            cmd.extend(shlex.split(bpf.strip()))
        return cmd

    cmd = [tool, "-i", interface, "-a", f"duration:{interval}", "-w", str(out_path)]
    if bpf and bpf.strip():
        cmd.extend(["-f", bpf.strip()])
    if snaplen > 0:
        cmd.extend(["-s", str(snaplen)])
    return cmd


def compress_file(src: Path) -> Path:
    gz_path = Path(str(src) + ".gz")
    with open(src, "rb") as f_in, gzip.open(gz_path, "wb") as f_out:
        shutil.copyfileobj(f_in, f_out)
    src.unlink(missing_ok=True)
    return gz_path


def upload_capture(
    server_url: str,
    file_path: Path,
    sensor_name: str,
    background: bool = True,
    timeout: int = 30,
    api_key: str | None = None,
) -> int:
    boundary = f"----PacketScopeBoundary{uuid.uuid4().hex}"
    qs = urllib.parse.urlencode(
        {
            "auto_ingest": "true",
            "background": "true" if background else "false",
            "sensor_name": sensor_name,
        }
    )
    url = f"{server_url.rstrip('/')}/api/captures?{qs}"

    file_bytes = file_path.read_bytes()
    header = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{file_path.name}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8")
    footer = f"\r\n--{boundary}--\r\n".encode("utf-8")
    body = header + file_bytes + footer

    headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Content-Length": str(len(body)),
    }
    if api_key:
        headers["X-Sensor-Key"] = api_key

    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers=headers,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return resp.status


def flush_spool(spool_dir: Path, server_url: str, sensor_name: str, api_key: str | None = None) -> tuple[int, int]:
    sent = 0
    failed = 0
    for path in sorted(spool_dir.iterdir()):
        if not path.is_file():
            continue
        if not (path.name.endswith(".pcap") or path.name.endswith(".pcapng") or path.name.endswith(".gz")):
            continue
        try:
            status = upload_capture(server_url, path, sensor_name, api_key=api_key)
            if 200 <= status < 300:
                path.unlink(missing_ok=True)
                sent += 1
            else:
                failed += 1
        except Exception as exc:
            print(f"[sensor] Upload failed for {path.name}: {exc}", file=sys.stderr)
            failed += 1
    return sent, failed


def send_heartbeat(
    server_url: str,
    sensor_name: str,
    interface: str,
    tool: str,
    spool_pending: int,
    api_key: str | None = None,
) -> None:
    url = f"{server_url.rstrip('/')}/api/live/sensor/heartbeat"
    payload = json.dumps(
        {
            "sensor_name": sensor_name,
            "hostname": socket.gethostname(),
            "os_name": platform.system(),
            "interface": interface,
            "tool": tool,
            "spool_pending": spool_pending,
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-Sensor-Key"] = api_key
    req = urllib.request.Request(url, data=payload, method="POST", headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5):
            pass
    except Exception:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="PacketScope Remote Sensor Agent")
    parser.add_argument("--server", required=True, help="PacketScope server URL (e.g. http://10.0.0.5:8000)")
    parser.add_argument("--interface", "-i", default="eth0", help="Network interface to capture on")
    parser.add_argument("--interval", "-G", type=int, default=30, help="Capture chunk duration in seconds")
    parser.add_argument("--bpf", "-f", default=None, help="Optional BPF capture filter (e.g. 'not port 8000')")
    parser.add_argument("--snaplen", "-s", type=int, default=0, help="Snap length in bytes (0 = full packet)")
    parser.add_argument("--sensor-name", default=socket.gethostname(), help="Sensor identifier sent to server")
    parser.add_argument("--spool-dir", default="./packetscope_spool", help="Local spool directory for backpressure")
    parser.add_argument("--tool", choices=["tcpdump", "dumpcap", "tshark"], default=None, help="Force capture tool")
    parser.add_argument("--compress", action="store_true", help="Gzip-compress captures before upload")
    parser.add_argument("--api-key", default=os.environ.get("PACKETSCOPE_SENSOR_KEY"), help="Optional X-Sensor-Key for authenticated uploads")
    parser.add_argument("--once", action="store_true", help="Run a single capture cycle and exit")
    args = parser.parse_args()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    tool, kind = find_capture_tool(args.tool)
    spool_dir = Path(args.spool_dir)
    spool_dir.mkdir(parents=True, exist_ok=True)

    print(f"[sensor] Starting PacketScope sensor '{args.sensor_name}' using {kind} ({tool}) on {args.interface}")
    print(f"[sensor] Shipping to {args.server} | spool={spool_dir}")

    while _RUNNING:
        ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        ext = "pcap" if kind == "tcpdump" else "pcapng"
        out_path = spool_dir / f"{args.sensor_name}_{ts_tag}_{uuid.uuid4().hex[:6]}.{ext}"
        cmd = build_capture_command(tool, kind, args.interface, args.interval, out_path, args.bpf, args.snaplen)

        try:
            subprocess.run(cmd, timeout=args.interval + 5, capture_output=True)
        except subprocess.TimeoutExpired:
            pass
        except Exception as exc:
            print(f"[sensor] Capture error: {exc}", file=sys.stderr)

        if out_path.exists() and out_path.stat().st_size > 24:
            if args.compress:
                out_path = compress_file(out_path)
            print(f"[sensor] Captured {out_path.name} ({out_path.stat().st_size} bytes)")
        elif out_path.exists():
            out_path.unlink(missing_ok=True)

        sent, failed = flush_spool(spool_dir, args.server, args.sensor_name, api_key=args.api_key)
        send_heartbeat(args.server, args.sensor_name, args.interface, kind, failed, api_key=args.api_key)
        if sent or failed:
            print(f"[sensor] Spool flush: sent={sent}, pending={failed}")

        if args.once:
            break
        if _RUNNING:
            time.sleep(0.2)

    print("[sensor] Shutting down.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
