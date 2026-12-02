from pathlib import Path
import shutil
import subprocess
import uuid
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend.config import CAPTURES_DIR, DATA_DIR
from backend.database import get_db
from backend.ingest.reader import detect_format
from backend.ingest.sessions import ingest_capture
from backend.models import Capture

router = APIRouter(prefix="/api/live", tags=["live"])

WATCH_DIR = DATA_DIR / "watch"
WATCH_DIR.mkdir(parents=True, exist_ok=True)


def _find_capture_tool() -> str | None:
    for name in ("dumpcap", "tshark"):
        found = shutil.which(name)
        if found:
            return found
    for candidate in (
        r"C:\Program Files\Wireshark\dumpcap.exe",
        r"C:\Program Files\Wireshark\tshark.exe",
    ):
        if Path(candidate).exists():
            return candidate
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
    tool = _find_capture_tool()
    if not tool:
        return {
            "available": False,
            "tool": None,
            "interfaces": [],
            "message": "Install Wireshark/Npcap (dumpcap or tshark) to enable live interface capture.",
        }
    try:
        out = subprocess.check_output([tool, "-D"], text=True, timeout=5)
        ifaces = [line.strip() for line in out.splitlines() if line.strip()]
        return {"available": True, "tool": tool, "interfaces": ifaces, "message": "Ready"}
    except Exception as exc:
        return {"available": False, "tool": tool, "interfaces": [], "message": str(exc)}


class LiveCaptureIn(BaseModel):
    interface: str = "1"
    duration_sec: int = 5


@router.post("/capture")
def run_live_capture(req: LiveCaptureIn, db: DbSession = Depends(get_db)):
    tool = _find_capture_tool()
    if not tool:
        raise HTTPException(status_code=501, detail="dumpcap/tshark not installed on this system")
    dur = max(1, min(60, req.duration_sec))
    filename = f"live_{uuid.uuid4().hex[:8]}.pcapng"
    dest = CAPTURES_DIR / filename
    try:
        subprocess.run(
            [tool, "-i", req.interface, "-a", f"duration:{dur}", "-w", str(dest)],
            check=True,
            timeout=dur + 10,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        raise HTTPException(status_code=500, detail=exc.stderr or str(exc)) from exc

    cap = Capture(
        filename=filename,
        file_path=str(dest),
        file_size=dest.stat().st_size,
        file_format="pcapng",
        status="pending",
    )
    db.add(cap)
    db.commit()
    db.refresh(cap)
    ingest_capture(db, cap.id)
    db.refresh(cap)
    return {"id": cap.id, "filename": cap.filename, "packet_count": cap.packet_count, "session_count": cap.session_count}
