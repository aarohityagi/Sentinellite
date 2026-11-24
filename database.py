"""SQLite persistence layer.

* Database file is created automatically on first use.
* Every statement is parameterised; user-supplied text is never concatenated
  into SQL (only whitelisted column names / ORDER BY clauses are).
* Writes happen inside explicit transactions (BEGIN IMMEDIATE ... COMMIT/ROLLBACK).
* The audit_records table carries BEFORE UPDATE / BEFORE DELETE triggers so the
  application cannot accidentally modify history. These triggers are a safety
  net against application bugs, NOT a security boundary: anyone with write
  access to the file can drop them. Tamper *evidence* comes from the hash
  chain in audit_integrity.py.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS import_batches (
    batch_id          TEXT PRIMARY KEY,
    source_file       TEXT NOT NULL,
    file_sha256       TEXT NOT NULL,
    format            TEXT NOT NULL,
    assumed_tz        TEXT NOT NULL,
    imported_at_utc   TEXT NOT NULL,
    total_records     INTEGER NOT NULL,
    parsed_records    INTEGER NOT NULL,
    rejected_records  INTEGER NOT NULL,
    new_events        INTEGER NOT NULL,
    duplicate_events  INTEGER NOT NULL,
    new_rejects       INTEGER NOT NULL,
    duplicate_rejects INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    event_id           TEXT PRIMARY KEY,
    timestamp_utc      TEXT NOT NULL,
    source_file        TEXT NOT NULL,
    source_line        INTEGER NOT NULL,
    username           TEXT,
    source_ip          TEXT,
    event_type         TEXT NOT NULL,
    result             TEXT NOT NULL,
    severity           TEXT NOT NULL,
    original_message   TEXT NOT NULL,
    ingestion_time_utc TEXT NOT NULL,
    batch_id           TEXT REFERENCES import_batches(batch_id)
);

CREATE TABLE IF NOT EXISTS rejected_records (
    reject_id          TEXT PRIMARY KEY,
    source_file        TEXT NOT NULL,
    source_line        INTEGER NOT NULL,
    reason             TEXT NOT NULL,
    original_record    TEXT NOT NULL,
    ingestion_time_utc TEXT NOT NULL,
    batch_id           TEXT REFERENCES import_batches(batch_id)
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id             TEXT PRIMARY KEY,
    rule_id              TEXT NOT NULL,
    rule_name            TEXT NOT NULL,
    severity             TEXT NOT NULL,
    detected_at_utc      TEXT NOT NULL,
    username             TEXT,
    source_ip            TEXT,
    explanation          TEXT NOT NULL,
    supporting_event_ids TEXT NOT NULL,          -- JSON array of event_ids (or reject_ids for LOG-001)
    window_start_utc     TEXT,
    window_end_utc       TEXT,
    status               TEXT NOT NULL DEFAULT 'Open',
    reviewed_at_utc      TEXT,
    dedup_key            TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS audit_records (
    audit_id       INTEGER PRIMARY KEY,
    timestamp_utc  TEXT NOT NULL,
    action         TEXT NOT NULL,
    record_id      TEXT,
    actor          TEXT NOT NULL,
    previous_hash  TEXT NOT NULL,
    record_hash    TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_records
BEGIN SELECT RAISE(ABORT, 'audit_records is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_records
BEGIN SELECT RAISE(ABORT, 'audit_records is append-only'); END;

CREATE INDEX IF NOT EXISTS idx_events_time     ON events(timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_events_user_ip  ON events(username, source_ip);
CREATE INDEX IF NOT EXISTS idx_events_ip       ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_type     ON events(event_type, result);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_rejects_file    ON rejected_records(source_file);
CREATE INDEX IF NOT EXISTS idx_alerts_rule     ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_status   ON alerts(status, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_time     ON alerts(detected_at_utc);
"""

_EVENT_COLUMNS = ("event_id", "timestamp_utc", "source_file", "source_line", "username", "source_ip",
                  "event_type", "result", "severity", "original_message", "ingestion_time_utc", "batch_id")
_ALERT_COLUMNS = ("alert_id", "rule_id", "rule_name", "severity", "detected_at_utc", "username", "source_ip",
                  "explanation", "supporting_event_ids", "window_start_utc", "window_end_utc", "status",
                  "reviewed_at_utc", "dedup_key")
_DISTINCT_WHITELIST = {"username", "source_ip", "event_type", "result", "severity", "source_file"}
_EVENT_ORDER_WHITELIST = {"timestamp_utc DESC", "timestamp_utc ASC"}


class DatabaseError(Exception):
    """Raised for storage problems with a message suitable for display."""


@dataclass
class EventFilter:
    start_utc: str | None = None          # inclusive, 'YYYY-MM-DDTHH:MM:SS.ffffffZ' or any prefix of it
    end_utc: str | None = None            # exclusive
    usernames: list[str] | None = None
    source_ips: list[str] | None = None
    event_types: list[str] | None = None
    results: list[str] | None = None
    severities: list[str] | None = None
    text: str | None = None               # substring search over username, IP, original record, event id

    def describe(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, [], "")}


@dataclass
class AlertFilter:
    severities: list[str] | None = None
    statuses: list[str] | None = None
    rule_ids: list[str] | None = None
    usernames: list[str] | None = None
    source_ips: list[str] | None = None
    start_utc: str | None = None          # on detected_at_utc, inclusive
    end_utc: str | None = None            # exclusive

    def describe(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, [], "")}


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _in_clause(column: str, values: list, clauses: list[str], params: list) -> None:
    if values:
        clauses.append(f"{column} IN ({','.join('?' * len(values))})")
        params.extend(values)


def _event_where(f: EventFilter | None) -> tuple[str, list]:
    clauses: list[str] = []
    params: list = []
    if f:
        if f.start_utc:
            clauses.append("timestamp_utc >= ?")
            params.append(f.start_utc)
        if f.end_utc:
            clauses.append("timestamp_utc < ?")
            params.append(f.end_utc)
        _in_clause("username", f.usernames or [], clauses, params)
        _in_clause("source_ip", f.source_ips or [], clauses, params)
        _in_clause("event_type", f.event_types or [], clauses, params)
        _in_clause("result", f.results or [], clauses, params)
        _in_clause("severity", f.severities or [], clauses, params)
        if f.text:
            like = f"%{_escape_like(f.text)}%"
            clauses.append("(username LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\' "
                           "OR original_message LIKE ? ESCAPE '\\' OR event_id LIKE ? ESCAPE '\\')")
            params.extend([like] * 4)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def _alert_where(f: AlertFilter | None) -> tuple[str, list]:
    clauses: list[str] = []
    params: list = []
    if f:
        _in_clause("severity", f.severities or [], clauses, params)
        _in_clause("status", f.statuses or [], clauses, params)
        _in_clause("rule_id", f.rule_ids or [], clauses, params)
        _in_clause("username", f.usernames or [], clauses, params)
        _in_clause("source_ip", f.source_ips or [], clauses, params)
        if f.start_utc:
            clauses.append("detected_at_utc >= ?")
            params.append(f.start_utc)
        if f.end_utc:
            clauses.append("detected_at_utc < ?")
            params.append(f.end_utc)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


class Database:
    """Thin wrapper: path handling, connections, transactions, schema creation."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path or config.DB_PATH)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.connect() as conn:
                conn.executescript(SCHEMA)
        except (OSError, sqlite3.Error) as exc:
            raise DatabaseError(f"Cannot open or create database at {self.path}: {exc}") from exc

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)  # autocommit; we BEGIN explicitly
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self):
        """All-or-nothing write transaction (BEGIN IMMEDIATE takes the write lock up front)."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    def backup_to(self, destination: str | Path) -> Path:
        """Consistent online copy using SQLite's backup API (safe while the app is running)."""
        dest = Path(destination)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as src:
            dst = sqlite3.connect(dest)
            try:
                src.backup(dst)
            finally:
                dst.close()
        return dest


# ---------------------------------------------------------------------------
# Writes (callers pass a connection from Database.transaction())
# ---------------------------------------------------------------------------
def insert_batch(conn: sqlite3.Connection, batch: dict) -> None:
    conn.execute(
        "INSERT INTO import_batches (batch_id, source_file, file_sha256, format, assumed_tz, imported_at_utc, "
        "total_records, parsed_records, rejected_records, new_events, duplicate_events, new_rejects, duplicate_rejects) "
        "VALUES (:batch_id, :source_file, :file_sha256, :format, :assumed_tz, :imported_at_utc, :total_records, "
        ":parsed_records, :rejected_records, :new_events, :duplicate_events, :new_rejects, :duplicate_rejects)",
        batch)


def insert_events(conn: sqlite3.Connection, events: list[dict], batch_id: str) -> tuple[int, int]:
    """INSERT OR IGNORE; returns (new, duplicates). Duplicates are identified by event_id."""
    new = 0
    for ev in events:
        row = {**ev, "batch_id": batch_id}
        cur = conn.execute(
            f"INSERT OR IGNORE INTO events ({','.join(_EVENT_COLUMNS)}) VALUES ({','.join(':' + c for c in _EVENT_COLUMNS)})",
            row)
        new += cur.rowcount
    return new, len(events) - new


def insert_rejects(conn: sqlite3.Connection, rejects: list[dict], batch_id: str) -> tuple[int, int]:
    new = 0
    for rj in rejects:
        cur = conn.execute(
            "INSERT OR IGNORE INTO rejected_records (reject_id, source_file, source_line, reason, original_record, "
            "ingestion_time_utc, batch_id) VALUES (:reject_id, :source_file, :source_line, :reason, :original_record, "
            ":ingestion_time_utc, :batch_id)", {**rj, "batch_id": batch_id})
        new += cur.rowcount
    return new, len(rejects) - new


def insert_alert(conn: sqlite3.Connection, alert: dict) -> bool:
    """Returns True if inserted, False if an alert with the same dedup_key already exists."""
    row = {**alert, "supporting_event_ids": json.dumps(alert["supporting_event_ids"])}
    row.setdefault("status", "Open")
    row.setdefault("reviewed_at_utc", None)
    cur = conn.execute(
        f"INSERT OR IGNORE INTO alerts ({','.join(_ALERT_COLUMNS)}) VALUES ({','.join(':' + c for c in _ALERT_COLUMNS)})",
        row)
    return cur.rowcount == 1


def mark_alert_reviewed(conn: sqlite3.Connection, alert_id: str, reviewed_at_utc: str) -> bool:
    cur = conn.execute("UPDATE alerts SET status='Reviewed', reviewed_at_utc=? WHERE alert_id=? AND status='Open'",
                       (reviewed_at_utc, alert_id))
    return cur.rowcount == 1


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------
def query_events(conn, f: EventFilter | None = None, limit: int | None = 1000, offset: int = 0,
                 order: str = "timestamp_utc DESC") -> list[dict]:
    if order not in _EVENT_ORDER_WHITELIST:
        raise ValueError("invalid sort order")
    where, params = _event_where(f)
    sql = f"SELECT * FROM events{where} ORDER BY {order}, event_id"
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params += [int(limit), int(offset)]
    return [dict(r) for r in conn.execute(sql, params)]


def count_events(conn, f: EventFilter | None = None) -> int:
    where, params = _event_where(f)
    return conn.execute(f"SELECT COUNT(*) FROM events{where}", params).fetchone()[0]


def distinct_values(conn, column: str) -> list[str]:
    if column not in _DISTINCT_WHITELIST:
        raise ValueError("column not allowed")
    return [r[0] for r in conn.execute(
        f"SELECT DISTINCT {column} FROM events WHERE {column} IS NOT NULL ORDER BY {column}")]


def events_over_time(conn, f: EventFilter | None = None, bucket: str = "hour") -> list[tuple[str, int]]:
    width = {"hour": 13, "day": 10}[bucket]
    where, params = _event_where(f)
    rows = conn.execute(f"SELECT substr(timestamp_utc,1,{width}) AS b, COUNT(*) FROM events{where} GROUP BY b ORDER BY b",
                        params).fetchall()
    return [(r[0], r[1]) for r in rows]


def time_span(conn) -> tuple[str | None, str | None]:
    r = conn.execute("SELECT MIN(timestamp_utc), MAX(timestamp_utc) FROM events").fetchone()
    return r[0], r[1]


def get_events_by_ids(conn, ids: list[str]) -> list[dict]:
    out: list[dict] = []
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        out += [dict(r) for r in conn.execute(
            f"SELECT * FROM events WHERE event_id IN ({','.join('?' * len(chunk))}) ORDER BY timestamp_utc, event_id", chunk)]
    return out


def get_rejects_by_ids(conn, ids: list[str]) -> list[dict]:
    out: list[dict] = []
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        out += [dict(r) for r in conn.execute(
            f"SELECT * FROM rejected_records WHERE reject_id IN ({','.join('?' * len(chunk))}) "
            "ORDER BY source_file, source_line", chunk)]
    return out


def all_rejects(conn) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM rejected_records ORDER BY source_file, source_line")]


def list_batches(conn, limit: int = 100) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM import_batches ORDER BY imported_at_utc DESC LIMIT ?", (limit,))]


def _alert_row(r) -> dict:
    d = dict(r)
    d["supporting_event_ids"] = json.loads(d["supporting_event_ids"])
    return d


def query_alerts(conn, f: AlertFilter | None = None, limit: int | None = 1000) -> list[dict]:
    where, params = _alert_where(f)
    sql = (f"SELECT * FROM alerts{where} ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
           "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, detected_at_utc DESC, alert_id")
    if limit is not None:
        sql += " LIMIT ?"
        params.append(int(limit))
    return [_alert_row(r) for r in conn.execute(sql, params)]


def get_alert(conn, alert_id: str) -> dict | None:
    r = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
    return _alert_row(r) if r else None


def alerts_for_event(conn, event_id: str) -> list[dict]:
    """Alerts whose supporting list references this event (JSON text match on a quoted id)."""
    like = f'%"{_escape_like(event_id)}"%'
    return [_alert_row(r) for r in conn.execute(
        "SELECT * FROM alerts WHERE supporting_event_ids LIKE ? ESCAPE '\\' ORDER BY detected_at_utc DESC", (like,))]


def overview_stats(conn) -> dict:
    total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    failed = conn.execute("SELECT COUNT(*) FROM events WHERE event_type='login_failure'").fetchone()[0]
    rejected = conn.execute("SELECT COUNT(*) FROM rejected_records").fetchone()[0]
    by_sev = {s: 0 for s in config.SEVERITY_ORDER}
    for sev, n in conn.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity"):
        by_sev[sev] = n
    open_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE status='Open'").fetchone()[0]
    return {"total_events": total, "failed_auth_events": failed, "rejected_records": rejected,
            "alerts_by_severity": by_sev, "open_alerts": open_alerts,
            "total_alerts": sum(by_sev.values())}
