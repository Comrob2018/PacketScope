from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("PCAP_VIEWER_DATA_DIR", str(BASE_DIR / "data")))
CAPTURES_DIR = DATA_DIR / "captures"
DB_PATH = Path(os.environ.get("PCAP_VIEWER_DB_PATH", str(DATA_DIR / "pcap_viewer.db")))
DATABASE_URL = os.environ.get("PACKETSCOPE_DATABASE_URL", f"sqlite:///{DB_PATH}")
IS_SQLITE = DATABASE_URL.startswith("sqlite")

DATA_DIR.mkdir(parents=True, exist_ok=True)
CAPTURES_DIR.mkdir(parents=True, exist_ok=True)

SENSOR_API_KEY = os.environ.get("PACKETSCOPE_SENSOR_KEY", "")
AUTH_ENABLED = os.environ.get("PACKETSCOPE_AUTH_ENABLED", "false").lower() in ("1", "true", "yes")
AUTH_SECRET = os.environ.get("PACKETSCOPE_AUTH_SECRET", "packetscope-dev-secret-change-in-prod")

RUNTIME_SETTINGS = {
    "carve_http": True,
    "max_carve_bytes": 10 * 1024 * 1024,
    "redact_pii": False,
    "auto_case_on_ingest": False,
}
