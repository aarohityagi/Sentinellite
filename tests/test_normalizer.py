from datetime import datetime, timezone

from log_parser import parse_auth_log, parse_csv
from normalizer import (UNAVAILABLE_LABEL, fmt_utc, normalize_event_type, normalize_parse_result, normalize_result,
                        parse_utc_text, severity_for, stable_id)

NOW = datetime(2026, 3, 14, 12, 0, tzinfo=timezone.utc)
LINE = "2026-03-14T10:15:00+00:00 h sshd[1]: Failed password for admin from 203.0.113.45 port 1 ssh2"
SCHEMA = {"event_id", "timestamp_utc", "source_file", "source_line", "username", "source_ip", "event_type",
          "result", "severity", "original_message", "ingestion_time_utc"}


def test_common_schema_and_original_preserved():
    events, rejects = normalize_parse_result(parse_auth_log(LINE, "a.log"), NOW)
    ev = events[0]
    assert SCHEMA <= set(ev) and not rejects
    assert ev["original_message"] == LINE and ev["source_file"] == "a.log" and ev["source_line"] == 1
    assert ev["timestamp_utc"] == "2026-03-14T10:15:00.000000Z" and ev["ingestion_time_utc"] == fmt_utc(NOW)
    assert (ev["event_type"], ev["result"], ev["severity"]) == ("login_failure", "failure", "Low")


def test_timestamp_text_roundtrip():
    assert parse_utc_text(fmt_utc(NOW)) == NOW


def test_event_ids_are_deterministic_and_unique():
    a = stable_id("EVT", "f.log", 1, "x")
    assert a == stable_id("EVT", "f.log", 1, "x")
    assert a != stable_id("EVT", "f.log", 2, "x") and a != stable_id("EVT", "g.log", 1, "x") and a != stable_id("EVT", "f.log", 1, "y")


def test_missing_username_and_ip_not_invented():
    csv_text = "timestamp,event_type\n2026-03-14T10:00:00Z,system_error\n"
    ev = normalize_parse_result(parse_csv(csv_text, "e.csv"), NOW)[0][0]
    assert ev["username"] is None and ev["source_ip"] is None
    assert UNAVAILABLE_LABEL == "(unavailable)"


def test_result_derived_only_from_explicit_event_type():
    csv_text = "timestamp,event_type\n2026-03-14T10:00:00Z,login_failure\n2026-03-14T10:00:01Z,mystery\n"
    ev = normalize_parse_result(parse_csv(csv_text, "e.csv"), NOW)[0]
    assert ev[0]["result"] == "failure" and ev[1]["result"] == "unknown" and ev[1]["event_type"] == "mystery"


def test_event_type_aliases_and_generic_login():
    assert normalize_event_type("Auth_Failure", "unknown") == "login_failure"
    assert normalize_event_type("SUCCESSFUL LOGIN", "unknown") == "login_success"
    assert normalize_event_type("login", "failure") == "login_failure"
    assert normalize_event_type("login", "unknown") == "login"
    assert normalize_event_type("", "unknown") == "unknown"
    assert normalize_event_type("Weird Type!!", "unknown") == "weird_type"


def test_result_aliases():
    assert [normalize_result(x) for x in ("OK", "denied", "ERR", "???", None)] == ["success", "failure", "error", "unknown", "unknown"]


def test_severity_mapping():
    assert severity_for("login_failure", "failure") == "Low"
    assert severity_for("login_success", "success") == "Info"
    assert severity_for("system_error", "error") == "Medium"
    assert severity_for("db_timeout", "error") == "Medium"
    assert severity_for("logout", "success") == "Info"


def test_rejected_records_preserved_with_reason():
    events, rejects = normalize_parse_result(parse_auth_log("garbage line\n" + LINE, "a.log"), NOW)
    assert len(events) == 1 and len(rejects) == 1
    assert rejects[0]["original_record"] == "garbage line" and rejects[0]["reason"] and rejects[0]["reject_id"].startswith("REJ-")
