from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT / "frontend"
DEFAULT_DATA_DIR = Path(os.environ.get("FL_DATA_DIR", ROOT / "data"))
# kept in your user folder and not in the project so copying the project or the data folder doesnt copy the keys
DEFAULT_KEY_FILE = Path(os.environ.get("FL_KEY_FILE", Path.home() / ".firmwarelens" / "keys.json"))

SESSION_COOKIE = "fl_session"
SESSION_IDLE_SECONDS = 30 * 60
SESSION_MAX_SECONDS = 8 * 60 * 60
COOKIE_SECURE = os.environ.get("FL_COOKIE_SECURE", "0") == "1"

BCRYPT_ROUNDS = 12
PASSWORD_MIN = 10
PASSWORD_MAX_BYTES = 72
USERNAME_PATTERN = r"^[a-z0-9][a-z0-9_.-]{2,31}$"
ROLES = ("admin", "analyst", "viewer")

LOGIN_FAILURES_PER_ACCOUNT = 5
LOGIN_FAILURES_PER_ADDRESS = 20
LOGIN_WINDOW_SECONDS = 15 * 60
UPLOADS_PER_MINUTE = 10

# the admin page can lower these limits but never go above them
CEILINGS = {
    "max_upload_mb": 100,
    "max_files": 10_000,
    "max_unpacked_mb": 500,
    "max_file_mb": 100,
    "max_ratio": 1000,
}
MAX_LABEL = 80
MAX_FILENAME = 200
MAX_PATH = 1024
ENGINE_TIMEOUT_SECONDS = 120

DEFAULT_CONFIG = {
    "entropy_threshold": 7.2,
    "entropy_min_bytes": 1024,
    "level_thresholds": {"medium": 20, "high": 45, "critical": 70},
    "severity_weights": {"info": 0, "low": 3, "medium": 10, "high": 20, "critical": 35},
    "max_hits_per_rule": 3,
    "disabled_rules": [],
    "limits": {
        "max_upload_mb": 20,
        "max_files": 2000,
        "max_unpacked_mb": 100,
        "max_file_mb": 25,
        "max_ratio": 200,
    },
}

SEVERITIES = ("critical", "high", "medium", "low", "info")
LEVELS = ("low", "medium", "high", "critical")
