import csv
import io
from datetime import datetime, timezone

import report_export as rep
from helpers import BASE, make_event


def _rows(text):
    return list(csv.reader(io.StringIO(text)))


def test_events_csv_header_rows_and_roundtrip():
    ev = make_event(1, BASE, user=None)
    rows = _rows(rep.events_to_csv([ev, make_event(2, BASE)]))
    assert rows[0] == rep.EVENT_CSV_COLUMNS and len(rows) == 3
    assert rows[1][rep.EVENT_CSV_COLUMNS.index("username")] == ""            # unavailable stays empty, not invented
    assert rows[2][rep.EVENT_CSV_COLUMNS.index("event_id")] == "EVT-0002"


def test_empty_export_has_only_header():
    assert _rows(rep.events_to_csv([])) == [rep.EVENT_CSV_COLUMNS]


def test_csv_formula_injection_neutralised():
    ev = make_event(1, BASE)
    ev["username"] = "=HYPERLINK(\"http://evil\",\"x\")"
    ev["original_message"] = "@SUM(1+1)"
    ev["source_file"] = "-cmd|calc"
    row = _rows(rep.events_to_csv([ev]))[1]
    for col in ("username", "original_message", "source_file"):
        assert row[rep.EVENT_CSV_COLUMNS.index(col)].startswith("'")
    assert rep.csv_safe(5) == 5 and rep.csv_safe("normal") == "normal"


def test_csv_handles_commas_quotes_and_newlines():
    ev = make_event(1, BASE)
    ev["original_message"] = 'he said "hi", then\nleft'
    assert _rows(rep.events_to_csv([ev]))[1][rep.EVENT_CSV_COLUMNS.index("original_message")] == 'he said "hi", then\nleft'


ALERT = {"alert_id": "ALR-1", "rule_id": "AUTH-001", "rule_name": "Repeated failed authentication attempts",
         "severity": "High", "detected_at_utc": "2026-03-14T12:00:00.000000Z", "username": "admin", "source_ip": "203.0.113.45",
         "status": "Open", "reviewed_at_utc": None, "window_start_utc": "a", "window_end_utc": "b",
         "explanation": "5 failures. This is an indicator that requires investigation.",
         "supporting_event_ids": ["EVT-0001", "EVT-0002"]}


def test_alerts_csv_joins_supporting_ids():
    rows = _rows(rep.alerts_to_csv([ALERT]))
    assert rows[0] == rep.ALERT_CSV_COLUMNS
    assert rows[1][rep.ALERT_CSV_COLUMNS.index("supporting_event_ids")] == "EVT-0001;EVT-0002"


def _report(valid=True, alerts=(ALERT,), **kw):
    result = {"valid": valid, "reason": "chain is internally consistent" if valid else "record modified",
              "first_invalid_id": None if valid else 4, "head_hash": "ab" * 32, "records_checked": 7}
    return rep.generate_audit_report(
        events=[make_event(1, BASE)], total_matching_events=1, alerts=list(alerts), event_filters={"usernames": ["admin"]},
        alert_filters={}, audit_result=result, audit_record_count=7, rejected_count=2,
        generated_at=datetime(2026, 3, 14, 12, 30, tzinfo=timezone.utc), **kw)


def test_report_contains_required_elements():
    text = _report()
    assert "2026-03-14T12:30:00.000000Z" in text                              # generation timestamp
    assert "usernames" in text and "admin" in text                             # filters
    assert "AUTH-001" in text and "ALR-1" in text and "EVT-0001, EVT-0002" in text   # rule IDs + event references
    assert "indicator" in text and "PASSED" in text and "not forensically certified" in text


def test_report_shows_failed_verification_and_first_invalid_record():
    text = _report(valid=False)
    assert "FAILED" in text and "First invalid audit record: 4" in text


def test_report_handles_no_alerts_and_truncates_long_reference_lists():
    assert "No alerts match" in _report(alerts=())
    big = {**ALERT, "supporting_event_ids": [f"EVT-{i}" for i in range(100)]}
    assert "(+75 more)" in _report(alerts=(big,))
