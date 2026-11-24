"""Shared test helpers (kept out of conftest.py so tests can import them cleanly)."""
import sqlite3
from datetime import datetime, timedelta, timezone

from normalizer import fmt_utc

BASE = datetime(2026, 3, 14, 10, 0, 0, tzinfo=timezone.utc)


def make_event(n: int, when: datetime, user="admin", ip="203.0.113.45", etype="login_failure", result="failure",
               source_file="t.log"):
    return {"event_id": f"EVT-{n:04d}", "timestamp_utc": fmt_utc(when), "source_file": source_file, "source_line": n,
            "username": user, "source_ip": ip, "event_type": etype, "result": result,
            "severity": "Low", "original_message": f"raw {n}", "ingestion_time_utc": fmt_utc(BASE), "batch_id": None}


def seconds(*offsets, **kw):
    """Failure events at BASE + each offset (seconds)."""
    return [make_event(i, BASE + timedelta(seconds=o), **kw) for i, o in enumerate(offsets, start=1)]


def raw_connection(path):
    """Plain sqlite3 connection, as a privileged attacker would use (bypasses the app)."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn
