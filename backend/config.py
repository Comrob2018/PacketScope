from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("PCAP_VIEWER_DATA_DIR", str(BASE_DIR / "data")))
CAPTURES_DIR = DATA_DIR / "captures"
DB_PATH = Path(os.environ.get("PCAP_VIEWER_DB_PATH", str(DATA_DIR / "pcap_viewer.db")))
DATABASE_URL = f"sqlite:///{DB_PATH}"

DATA_DIR.mkdir(parents=True, exist_ok=True)
CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
