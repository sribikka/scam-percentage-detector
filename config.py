import os
from pathlib import Path

BASE_DIR = Path(__file__).parent.resolve()
SECRET_KEY = os.environ.get("SCAM_SECRET_KEY", "change-this-to-a-random-string-32bytes!")

# DATABASE_URL is set on Vercel (Neon Postgres connection string).
# Locally, falls back to SQLite in /tmp so the same code works everywhere.
DATABASE_URL = os.environ.get("DATABASE_URL", "")

# SQLite fallback path — /tmp is the only writable dir on Vercel
_tmp_sqlite = Path("/tmp") / "scam_detector.db"
DATABASE_PATH = BASE_DIR / "scam_detector.db"   # local dev only

RULES_FILE = BASE_DIR / "rules.json"
SCAM_THRESHOLD = 50
HISTORY_LIMIT = 20

# Legacy shim — nothing reads this anymore but kept to avoid import errors
USERS = {"admin": "admin123"}
