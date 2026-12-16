from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "database" / "security.db"
REPORTS_DIR = BASE_DIR / "reports"
FIM_WATCH_DIR = BASE_DIR / "fim_watch"

SECRET_KEY = os.environ.get("CYBERSHIELD_SECRET", "cybershield360-pro-secret-2026")
ALLOWED_SCAN_TARGETS = {"127.0.0.1", "localhost"}

FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_SEC = 300
LOCKOUT_DURATION_SEC = 120
