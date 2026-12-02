from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.api.captures import router as captures_router
from backend.api.conversations import router as conversations_router
from backend.api.intel import router as intel_router
from backend.api.live import router as live_router
from backend.api.notes import router as notes_router
from backend.api.packets import router as packets_router
from backend.api.sessions import router as sessions_router
from backend.api.spiview import router as spiview_router
from backend.api.timeline import router as timeline_router
from backend.database import init_db

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="PacketScope",
    description="Wireshark-style packet inspection and Arkime-style session search platform",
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

app.include_router(captures_router)
app.include_router(conversations_router)
app.include_router(intel_router)
app.include_router(live_router)
app.include_router(notes_router)
app.include_router(packets_router)
app.include_router(sessions_router)
app.include_router(spiview_router)
app.include_router(timeline_router)


@app.get("/api/health")
def health():
    return {"status": "ok"}


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(FRONTEND_DIR / "index.html"))
