import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path
import shutil
import time
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend.config import CAPTURES_DIR, DATA_DIR, DB_PATH, RUNTIME_SETTINGS
from backend.database import get_db, init_db
from backend.ingest.plugins import reload_plugins
from backend.models import Capture, Packet, Session

from backend.api.auth import router as auth_router
from backend.api.captures import router as captures_router
from backend.api.cases import cases_router, hunts_router
from backend.api.conversations import router as conversations_router
from backend.api.events import event_bus, router as events_router
from backend.api.intel import router as intel_router
from backend.api.live import router as live_router
from backend.api.map import router as map_router
from backend.api.notes import router as notes_router
from backend.api.packets import router as packets_router
from backend.api.sessions import router as sessions_router
from backend.api.spiview import router as spiview_router
from backend.api.timeline import router as timeline_router

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


async def _background_scheduler():
    from backend.api.live import WATCH_DIR
    from backend.api.captures import RetentionIn, run_retention
    from backend.database import SessionLocal
    from backend.ingest.reader import detect_format
    from backend.ingest.sessions import ingest_capture
    import uuid

    interval = max(5, int(os.environ.get("WIRECHISEL_WATCH_INTERVAL_SEC", "30")))
    ret_days = int(os.environ.get("WIRECHISEL_RETENTION_DAYS", "0"))
    while True:
        await asyncio.sleep(interval)
        db = SessionLocal()
        try:
            now = time.time()
            for p in sorted(WATCH_DIR.iterdir()):
                if not (p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap", ".gz")):
                    continue
                if now - p.stat().st_mtime < 1.5:
                    continue
                try:
                    fmt = detect_format(str(p))
                    dest = CAPTURES_DIR / f"{uuid.uuid4().hex}_{p.name}"
                    shutil.move(str(p), str(dest))
                    cap = Capture(filename=p.name, file_path=str(dest), file_size=dest.stat().st_size, file_format=fmt, status="pending")
                    db.add(cap)
                    db.commit()
                    db.refresh(cap)
                    ingest_capture(db, cap.id)
                    await event_bus.broadcast("watch_ingested", {"capture_id": cap.id, "filename": cap.filename})
                except Exception:
                    continue
            if ret_days > 0:
                run_retention(RetentionIn(max_age_days=ret_days), db=db)
        except Exception:
            pass
        finally:
            db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    event_bus.loop = asyncio.get_running_loop()
    task = asyncio.create_task(_background_scheduler())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="WireChisel",
    description="Network packet analysis, session search, and threat-hunting platform",
    version="1.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(captures_router)
app.include_router(cases_router)
app.include_router(hunts_router)
app.include_router(conversations_router)
app.include_router(events_router)
app.include_router(intel_router)
app.include_router(live_router)
app.include_router(map_router)
app.include_router(notes_router)
app.include_router(packets_router)
app.include_router(sessions_router)
app.include_router(spiview_router)
app.include_router(timeline_router)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/health/details")
def health_details(db: DbSession = Depends(get_db)):
    db_size = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    captures_bytes = sum(p.stat().st_size for p in CAPTURES_DIR.glob("*") if p.is_file())
    disk = shutil.disk_usage(str(DATA_DIR))
    return {
        "status": "ok",
        "db_size_bytes": db_size,
        "captures_size_bytes": captures_bytes,
        "disk_free_bytes": disk.free,
        "disk_total_bytes": disk.total,
        "captures_count": db.query(Capture).count(),
        "packets_count": db.query(Packet).count(),
        "sessions_count": db.query(Session).count(),
        "plugins_loaded": reload_plugins(),
    }


class SettingsIn(BaseModel):
    carve_http: bool = True
    max_carve_bytes: int = 10 * 1024 * 1024
    redact_pii: bool = False
    auto_case_on_ingest: bool = False


@app.get("/api/settings")
def get_settings():
    return RUNTIME_SETTINGS


@app.post("/api/settings")
def update_settings(req: SettingsIn):
    RUNTIME_SETTINGS["carve_http"] = req.carve_http
    RUNTIME_SETTINGS["max_carve_bytes"] = max(1024, req.max_carve_bytes)
    RUNTIME_SETTINGS["redact_pii"] = req.redact_pii
    RUNTIME_SETTINGS["auto_case_on_ingest"] = req.auto_case_on_ingest
    return RUNTIME_SETTINGS


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(FRONTEND_DIR / "index.html"))
