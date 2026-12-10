from contextlib import asynccontextmanager
from pathlib import Path
import shutil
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
from backend.api.intel import router as intel_router
from backend.api.live import router as live_router
from backend.api.map import router as map_router
from backend.api.notes import router as notes_router
from backend.api.packets import router as packets_router
from backend.api.sessions import router as sessions_router
from backend.api.spiview import router as spiview_router
from backend.api.timeline import router as timeline_router

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="PacketScope",
    description="Network packet analysis, session search, and threat-hunting platform",
    version="0.1.0",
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
