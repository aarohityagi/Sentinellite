"""Central configuration for SentinelLite.

Everything tunable lives here so behaviour is easy to explain and audit.
Nothing in this module touches the network.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

APP_NAME = "SentinelLite"
APP_VERSION = "1.0.0"
APP_ACTOR = "sentinellite-app"  # identity written into audit records

# Database location. Override with the SENTINELLITE_DB environment variable.
# Backing up = copying this single file while the app is stopped (see README).
DB_PATH = Path(os.environ.get("SENTINELLITE_DB", str(BASE_DIR / "data" / "sentinellite.db")))

SAMPLE_DIR = BASE_DIR / "sample_logs"

# --- Ingestion limits (imported files are untrusted data) -------------------
SUPPORTED_EXTENSIONS = (".log", ".txt", ".csv", ".json")
MAX_UPLOAD_MB = 10
MAX_RECORDS_PER_FILE = 100_000
MAX_ORIGINAL_CHARS = 8192   # original record text is truncated (and marked) beyond this
MAX_FIELD_CHARS = 256       # extracted fields (username, event_type, ...) are capped

# Time zone assumed for timestamps that carry no offset (explicit, never silent).
DEFAULT_ASSUMED_TZ = "UTC"

SEVERITY_ORDER = ["Info", "Low", "Medium", "High", "Critical"]
ALERT_STATUSES = ["Open", "Reviewed"]

# --- Detection rule parameters ----------------------------------------------
DEFAULT_RULES = {
    "AUTH-001": {"enabled": True, "threshold": 5, "window_seconds": 120},
    "AUTH-002": {"enabled": True, "failed_threshold": 3, "window_seconds": 600},
    "LOG-001": {"enabled": True},
    "SYS-001": {"enabled": True, "threshold": 5, "window_seconds": 300},
}


def merged_rules(overrides: dict | None = None) -> dict:
    """Return DEFAULT_RULES with per-rule overrides applied (non-destructive)."""
    rules = copy.deepcopy(DEFAULT_RULES)
    for rule_id, params in (overrides or {}).items():
        if rule_id in rules:
            rules[rule_id].update(params)
    return rules
