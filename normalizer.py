"""Convert parsed records into SentinelLite's common event schema.

Common schema (one row per stored event):
  event_id, timestamp_utc, source_file, source_line, username, source_ip,
  event_type, result, severity, original_message, ingestion_time_utc

Rules of the road
-----------------
* Nothing is invented. A missing username / source IP is stored as NULL and
  shown as "(unavailable)" in the UI. A record with no usable timestamp is
  REJECTED (never given a made-up time).
* event_type / result are 'unknown' when the source does not provide them.
  They are only *derived* when the source gives the other one (e.g. type
  'login_failure' with no result -> result 'failure').
* Deduplication policy: event_id = "EVT-" + SHA-256(source_file, source_line,
  original_record)[:24]. Importing the same file again produces identical IDs,
  so the database skips them (idempotent import). Limitation: the same content
  under a different filename is treated as new data.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

import config
from log_parser import ParsedRecord, ParseResult

UNAVAILABLE_LABEL = "(unavailable)"

_SLUG_RE = re.compile(r"[^a-z0-9_.-]+")

_FAILURE_TYPES = {"login_failure", "auth_failure", "authentication_failure", "failed_login",
                  "login_failed", "logon_failure", "authentication_failed"}
_SUCCESS_TYPES = {"login_success", "auth_success", "authentication_success", "successful_login",
                  "login_succeeded", "logon_success", "authentication_succeeded"}
_ERROR_TYPES = {"error", "system_error", "sys_error"}
_GENERIC_LOGIN = {"login", "auth", "authentication", "logon"}

_RESULT_ALIASES = {
    "success": "success", "succeeded": "success", "ok": "success", "accepted": "success", "allowed": "success",
    "failure": "failure", "fail": "failure", "failed": "failure", "denied": "failure", "rejected": "failure",
    "error": "error", "err": "error",
}

_SEVERITY_BY_TYPE = {"login_failure": "Low", "login_success": "Info", "system_error": "Medium"}


def fmt_utc(dt: datetime) -> str:
    """Fixed-width UTC text (sortable as a string): 2026-03-14T10:15:00.000000Z"""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc_text(text: str) -> datetime:
    """Inverse of fmt_utc."""
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def stable_id(prefix: str, source_file: str, source_line: int, original: str) -> str:
    digest = hashlib.sha256("\x1f".join([source_file, str(source_line), original]).encode("utf-8")).hexdigest()
    return f"{prefix}-{digest[:24]}"


def _slug(value: str | None) -> str | None:
    if not value:
        return None
    s = _SLUG_RE.sub("_", value.strip().lower()).strip("_")
    return s[:64] or None


def normalize_result(raw: str | None) -> str:
    key = _slug(raw)
    return _RESULT_ALIASES.get(key, "unknown") if key else "unknown"


def normalize_event_type(raw: str | None, result: str) -> str:
    t = _slug(raw)
    if t is None:
        return "unknown"
    if t in _FAILURE_TYPES:
        return "login_failure"
    if t in _SUCCESS_TYPES:
        return "login_success"
    if t in _ERROR_TYPES:
        return "system_error"
    if t in _GENERIC_LOGIN and result in ("success", "failure"):
        return f"login_{result}"
    return t


def severity_for(event_type: str, result: str) -> str:
    if event_type in _SEVERITY_BY_TYPE:
        return _SEVERITY_BY_TYPE[event_type]
    return "Medium" if result == "error" else "Info"


def normalize_record(rec: ParsedRecord, ingestion_time: datetime) -> dict:
    """Accepted ParsedRecord -> event dict in the common schema."""
    f = rec.fields or {}
    result = normalize_result(f.get("result"))
    event_type = normalize_event_type(f.get("event_type"), result)
    if result == "unknown":  # derive only from an explicit event type
        result = {"login_failure": "failure", "login_success": "success", "system_error": "error"}.get(event_type, "unknown")
    return {
        "event_id": stable_id("EVT", rec.source_file, rec.source_line, rec.original),
        "timestamp_utc": fmt_utc(f["timestamp"]),
        "source_file": rec.source_file,
        "source_line": rec.source_line,
        "username": f.get("username"),
        "source_ip": f.get("source_ip"),
        "event_type": event_type,
        "result": result,
        "severity": severity_for(event_type, result),
        "original_message": rec.original,
        "ingestion_time_utc": fmt_utc(ingestion_time),
    }


def make_reject(rec: ParsedRecord, ingestion_time: datetime) -> dict:
    return {
        "reject_id": stable_id("REJ", rec.source_file, rec.source_line, rec.original),
        "source_file": rec.source_file,
        "source_line": rec.source_line,
        "reason": rec.error or "unknown error",
        "original_record": rec.original,
        "ingestion_time_utc": fmt_utc(ingestion_time),
    }


def normalize_parse_result(pr: ParseResult, ingestion_time: datetime | None = None) -> tuple[list[dict], list[dict]]:
    """Return (events, rejects). Rejected records are preserved, never dropped."""
    now = ingestion_time or datetime.now(timezone.utc)
    events: dict[str, dict] = {}
    rejects: dict[str, dict] = {}
    for rec in pr.records:
        if rec.error is None:
            ev = normalize_record(rec, now)
            events.setdefault(ev["event_id"], ev)
        else:
            rj = make_reject(rec, now)
            rejects.setdefault(rj["reject_id"], rj)
    return list(events.values()), list(rejects.values())
