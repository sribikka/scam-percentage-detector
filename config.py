import os
from pathlib import Path

BASE_DIR = Path(__file__).parent.resolve()
SECRET_KEY = os.environ.get("SCAM_SECRET_KEY", "change-this-to-a-random-string-32bytes!")
DATABASE_PATH = BASE_DIR / "scam_detector.db"
RULES_FILE = BASE_DIR / "rules.json"
SCAM_THRESHOLD = 50
HISTORY_LIMIT = 20

# Legacy flat-dict kept so old modules that import USERS don't break;
# actual auth now goes through the DB.
USERS = {"admin": "admin123"}
