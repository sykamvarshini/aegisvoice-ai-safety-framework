"""Application configuration loaded from environment variables with safe defaults."""

from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("AEGIS_DATA_DIR", BASE_DIR / "data"))
DB_PATH = Path(os.getenv("AEGIS_DB_PATH", DATA_DIR / "aegis_audit.db"))
POLICY_PATH = Path(
    os.getenv("AEGIS_POLICY_PATH", Path(__file__).resolve().parent / "policies" / "default_policies.json")
)
MAX_TRANSCRIPT_CHARS = int(os.getenv("AEGIS_MAX_TRANSCRIPT_CHARS", "100000"))
MAX_BATCH_ITEMS = int(os.getenv("AEGIS_MAX_BATCH_ITEMS", "5000"))
APP_HOST = os.getenv("AEGIS_HOST", "0.0.0.0")
APP_PORT = int(os.getenv("AEGIS_PORT", "8000"))
