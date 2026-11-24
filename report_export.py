"""CSV exports and the human-readable audit report.

CSV safety: log content is untrusted. A cell that starts with = + - @ (or a
tab / carriage return) can be executed as a formula when the CSV is opened in
Excel ("CSV injection"). Text cells starting with those characters are
prefixed with a single quote so spreadsheets treat them as text.
"""
from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import datetime, timezone

import config
from normalizer import UNAVAILABLE_LABEL, fmt_utc

EVENT_CSV_COLUMNS = ["event_id", "timestamp_utc", "source_file", "source_line", "username", "source_ip",
                     "event_type", "result", "severity", "original_message", "ingestion_time_utc"]
ALERT_CSV_COLUMNS = ["alert_id", "rule_id", "rule_name", "severity", "detected_at_utc", "username", "source_ip",
                     "status", "reviewed_at_utc", "window_start_utc", "window_end_utc", "explanation",
                     "supporting_event_ids"]
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value):
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _to_csv(rows: list[dict], columns: list[str]) -> str:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        out = []
        for col in columns:
            v = row.get(col)
            if isinstance(v, (list, tuple)):
                v = ";".join(str(x) for x in v)
            out.append("" if v is None else csv_safe(v))
        writer.writerow(out)
    return buf.getvalue()


def events_to_csv(events: list[dict]) -> str:
    return _to_csv(events, EVENT_CSV_COLUMNS)


def alerts_to_csv(alerts: list[dict]) -> str:
    return _to_csv(alerts, ALERT_CSV_COLUMNS)


def _fmt(v) -> str:
    return UNAVAILABLE_LABEL if v in (None, "") else str(v)


def generate_audit_report(*, events: list[dict], total_matching_events: int, alerts: list[dict],
                          event_filters: dict, alert_filters: dict, audit_result: dict,
                          audit_record_count: int, rejected_count: int, max_refs_per_alert: int = 25,
                          generated_at: datetime | None = None) -> str:
    """Plain-text/Markdown report suitable for printing or attaching to a review."""
    ts = fmt_utc(generated_at or datetime.now(timezone.utc))
    L: list[str] = []
    add = L.append
    add(f"# {config.APP_NAME} Audit Report")
    add("")
    add(f"- Generated (UTC): {ts}")
    add(f"- Application version: {config.APP_VERSION}")
    add(f"- Event filters: {event_filters or 'none (all events)'}")
    add(f"- Alert filters: {alert_filters or 'none (all alerts)'}")
    add("")
    add("## 1. Summary")
    add(f"- Events matching filters: {total_matching_events}")
    add(f"- Rejected (malformed/unsupported) records stored: {rejected_count}")
    add(f"- Alerts matching filters: {len(alerts)}")
    by_sev = Counter(a["severity"] for a in alerts)
    add("- Alerts by severity: " + (", ".join(f"{s}: {by_sev[s]}" for s in reversed(config.SEVERITY_ORDER) if by_sev[s]) or "none"))
    by_type = Counter(e["event_type"] for e in events)
    shown = f" (first {len(events)} of {total_matching_events} events sampled)" if len(events) < total_matching_events else ""
    add("- Event types: " + (", ".join(f"{t}: {n}" for t, n in by_type.most_common()) or "none") + shown)
    add("")
    add("## 2. Alerts (indicators requiring investigation)")
    add("These alerts are rule-based indicators. They are not confirmed attacks and each needs human review.")
    add("")
    if not alerts:
        add("No alerts match the selected filters.")
    for a in alerts:
        refs = a["supporting_event_ids"]
        ref_text = ", ".join(refs[:max_refs_per_alert]) + (f" (+{len(refs) - max_refs_per_alert} more)" if len(refs) > max_refs_per_alert else "")
        add(f"### {a['alert_id']} - {a['rule_id']} {a['rule_name']}")
        add(f"- Severity: {a['severity']}   Status: {a['status']}"
            + (f" (reviewed {a['reviewed_at_utc']})" if a.get("reviewed_at_utc") else ""))
        add(f"- Detected (UTC): {a['detected_at_utc']}")
        add(f"- Username: {_fmt(a.get('username'))}   Source IP: {_fmt(a.get('source_ip'))}")
        if a.get("window_start_utc"):
            add(f"- Window (UTC): {a['window_start_utc']} to {a['window_end_utc']}")
        add(f"- Why it triggered: {a['explanation']}")
        add(f"- Supporting references ({len(refs)}): {ref_text}")
        add("")
    add("## 3. Audit trail integrity")
    add(f"- Audit records: {audit_record_count}")
    add(f"- Hash-chain verification: {'PASSED' if audit_result['valid'] else 'FAILED'} - {audit_result['reason']}")
    if audit_result.get("first_invalid_id") is not None:
        add(f"- First invalid audit record: {audit_result['first_invalid_id']}")
    add(f"- Chain head hash: {audit_result.get('head_hash') or 'n/a'}")
    add("")
    add("## 4. Limitations")
    add("- A hash chain makes tampering evident; it cannot prevent a privileged user from rewriting the whole database and chain.")
    add("- Verify against a checkpoint stored separately from this database to detect truncation or a full rewrite.")
    add("- This report is not forensically certified evidence.")
    add("")
    return "\n".join(L)
