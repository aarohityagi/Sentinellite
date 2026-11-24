"""Application workflows that tie the modules together (UI-independent).

import -> normalise -> store -> audit -> detect -> store alerts -> audit

Keeping this out of app.py means the whole workflow is covered by pytest
without needing Streamlit.
"""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import audit_integrity as audit
import config
import database as dbm
import detection_rules as rules_mod
from database import Database
from log_parser import ParseResult, parse_file, parse_tz_offset
from normalizer import fmt_utc, normalize_parse_result


@dataclass
class ImportSummary:
    source_file: str
    fmt: str = "unsupported"
    batch_id: str | None = None
    total_records: int = 0
    parsed_records: int = 0
    rejected_records: int = 0
    skipped_lines: int = 0
    new_events: int = 0
    duplicate_events: int = 0
    new_rejects: int = 0
    duplicate_rejects: int = 0
    new_alerts: int = 0
    error: str | None = None


def preview_file(filename: str, data: bytes, tz_text: str = config.DEFAULT_ASSUMED_TZ,
                 syslog_year: int | None = None) -> tuple[ParseResult, list[dict], list[dict]]:
    """Parse + normalise WITHOUT touching the database."""
    try:
        tz = parse_tz_offset(tz_text)
    except ValueError as exc:
        return ParseResult(filename, "unsupported", fatal_error=str(exc)), [], []
    pr = parse_file(filename, data, tz, syslog_year)
    if pr.fatal_error:
        return pr, [], []
    events, rejects = normalize_parse_result(pr)
    return pr, events, rejects


def import_file(db: Database, filename: str, data: bytes, tz_text: str = config.DEFAULT_ASSUMED_TZ,
                syslog_year: int | None = None, rules: dict | None = None, detect: bool = True,
                actor: str = config.APP_ACTOR, now: datetime | None = None) -> ImportSummary:
    """Import one file in a single transaction (events + rejects + batch + audit record)."""
    now = now or datetime.now(timezone.utc)
    pr, _, _ = preview_file(filename, data, tz_text, syslog_year)
    summary = ImportSummary(source_file=pr.source_file, fmt=pr.fmt)
    if pr.fatal_error:
        summary.error = pr.fatal_error
        return summary
    events, rejects = normalize_parse_result(pr, now)
    batch_id = f"BATCH-{uuid.uuid4().hex[:12]}"
    with db.transaction() as conn:
        dbm.insert_batch(conn, {
            "batch_id": batch_id, "source_file": pr.source_file, "file_sha256": hashlib.sha256(data).hexdigest(),
            "format": pr.fmt, "assumed_tz": tz_text, "imported_at_utc": fmt_utc(now),
            "total_records": pr.total, "parsed_records": len(pr.accepted), "rejected_records": len(pr.rejected),
            "new_events": 0, "duplicate_events": 0, "new_rejects": 0, "duplicate_rejects": 0})
        new_ev, dup_ev = dbm.insert_events(conn, events, batch_id)
        new_rj, dup_rj = dbm.insert_rejects(conn, rejects, batch_id)
        conn.execute("UPDATE import_batches SET new_events=?, duplicate_events=?, new_rejects=?, duplicate_rejects=? "
                     "WHERE batch_id=?", (new_ev, dup_ev, new_rj, dup_rj, batch_id))
        audit.append_audit(conn, "IMPORT_BATCH", batch_id, actor, now)
    summary.batch_id = batch_id
    summary.total_records, summary.parsed_records, summary.rejected_records = pr.total, len(pr.accepted), len(pr.rejected)
    summary.skipped_lines = pr.skipped_lines
    summary.new_events, summary.duplicate_events = new_ev, dup_ev
    summary.new_rejects, summary.duplicate_rejects = new_rj, dup_rj
    if detect:
        summary.new_alerts = len(run_detection(db, rules, actor, now))
    return summary


def run_detection(db: Database, rules: dict | None = None, actor: str = config.APP_ACTOR,
                  now: datetime | None = None) -> list[dict]:
    """Run all rules over ALL stored data; store only alerts not already present. Idempotent."""
    now = now or datetime.now(timezone.utc)
    rule_cfg = config.merged_rules(rules)
    created: list[dict] = []
    with db.transaction() as conn:
        events = dbm.query_events(conn, None, limit=None, order="timestamp_utc ASC")
        rejects = dbm.all_rejects(conn)
        existing = dbm.query_alerts(conn, None, limit=None)
        fresh = rules_mod.filter_duplicates(rules_mod.detect_all(events, rejects, rule_cfg), existing)
        for cand in fresh:
            alert = {**cand, "alert_id": "ALR-" + cand["dedup_key"][:16], "detected_at_utc": fmt_utc(now),
                     "status": "Open", "reviewed_at_utc": None}
            if dbm.insert_alert(conn, alert):
                audit.append_audit(conn, "ALERT_CREATED", alert["alert_id"], actor, now)
                created.append(alert)
    return created


def review_alert(db: Database, alert_id: str, actor: str = config.APP_ACTOR,
                 now: datetime | None = None) -> bool:
    """Mark an Open alert as Reviewed and write an audit record. False if not found / already reviewed."""
    now = now or datetime.now(timezone.utc)
    with db.transaction() as conn:
        if not dbm.mark_alert_reviewed(conn, alert_id, fmt_utc(now)):
            return False
        audit.append_audit(conn, "ALERT_REVIEWED", alert_id, actor, now)
    return True


def load_demo(db: Database, rules: dict | None = None) -> list[ImportSummary]:
    """Import every file in sample_logs/ (idempotent: a second call adds no events or alerts)."""
    out = []
    for path in sorted(config.SAMPLE_DIR.iterdir()):
        if path.suffix.lower() in config.SUPPORTED_EXTENSIONS:
            out.append(import_file(db, path.name, path.read_bytes(), "UTC", 2026, rules, detect=False))
    run_detection(db, rules)
    return out


def backup_database(db: Database, directory: Path | None = None) -> Path:
    directory = Path(directory or db.path.parent / "backups")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = db.backup_to(directory / f"sentinellite-{stamp}.db")
    with db.transaction() as conn:
        audit.append_audit(conn, "DATABASE_BACKUP", dest.name)
    return dest


def tamper_demo(db: Database) -> list[dict] | None:
    """Demonstration only: tamper with COPIES of the database and verify each.

    The real database is never modified. Returns None if there are fewer than
    3 audit records. Scenario 3 shows the honest limitation: truncation passes
    the plain chain check and is only caught by an external checkpoint.
    """
    with db.connect() as conn:
        records = audit.list_audit_records(conn)
        checkpoint = audit.get_checkpoint(conn)
    if len(records) < 3:
        return None
    middle = records[len(records) // 2]["audit_id"]
    last = records[-1]["audit_id"]
    scenarios = [
        ("Modify the action text of a middle record", f"UPDATE audit_records SET action='TAMPERED' WHERE audit_id={middle}"),
        ("Delete a middle record", f"DELETE FROM audit_records WHERE audit_id={middle}"),
        ("Delete the most recent record (truncation)", f"DELETE FROM audit_records WHERE audit_id={last}"),
    ]
    results = []
    tmpdir = Path(tempfile.mkdtemp(prefix="sentinellite-tamper-"))
    try:
        for title, sql in scenarios:
            copy = db.backup_to(tmpdir / "copy.db")
            c = sqlite3.connect(copy)
            c.row_factory = sqlite3.Row
            try:
                c.execute("DROP TRIGGER IF EXISTS audit_no_update")  # a privileged attacker can do this
                c.execute("DROP TRIGGER IF EXISTS audit_no_delete")
                c.execute(sql)
                c.commit()
                chain = audit.verify_chain(c)
                cp = audit.verify_against_checkpoint(c, checkpoint)
            finally:
                c.close()
            copy.unlink(missing_ok=True)
            results.append({"scenario": title, "chain_check": chain, "checkpoint_check": cp})
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return results
