import json
from datetime import timezone

import pytest

import config
from log_parser import (parse_auth_log, parse_csv, parse_file, parse_json, parse_timestamp, parse_tz_offset,
                        validate_ip)

UTC = timezone.utc
ISO_FAIL = "2026-03-14T10:15:00.000000+00:00 host sshd[1]: Failed password for admin from 203.0.113.45 port 4001 ssh2"
ISO_OK = "2026-03-14T10:19:10.000000+00:00 host sshd[2]: Accepted publickey for alice from 198.51.100.10 port 22 ssh2"


# ---- time zones --------------------------------------------------------
def test_timestamp_offset_converted_to_utc():
    assert parse_timestamp("2026-03-14T19:55:30+05:30").isoformat() == "2026-03-14T14:25:30+00:00"


def test_timestamp_z_suffix():
    assert parse_timestamp("2026-03-14T10:00:00Z").isoformat() == "2026-03-14T10:00:00+00:00"


def test_naive_timestamp_uses_explicit_assumed_tz():
    dt = parse_timestamp("2026-03-14 10:00:00", parse_tz_offset("+05:30"))
    assert dt.isoformat() == "2026-03-14T04:30:00+00:00"


def test_naive_timestamp_defaults_to_utc():
    assert parse_timestamp("2026-03-14 10:00:00").isoformat() == "2026-03-14T10:00:00+00:00"


def test_epoch_timestamp():
    assert parse_timestamp(1773500400).tzinfo is not None


@pytest.mark.parametrize("bad", ["", "not a time", "2026-13-45T00:00:00Z", True, "1850-01-01T00:00:00Z"])
def test_invalid_timestamps_raise(bad):
    with pytest.raises(ValueError):
        parse_timestamp(bad)


@pytest.mark.parametrize("text,hours", [("UTC", 0), ("Z", 0), ("+05:30", 5.5), ("-0800", -8), ("+5", 5), ("UTC+01:00", 1)])
def test_tz_offset_forms(text, hours):
    assert parse_tz_offset(text).utcoffset(None).total_seconds() == hours * 3600


def test_tz_offset_invalid():
    with pytest.raises(ValueError):
        parse_tz_offset("Mars/Olympus")


# ---- IP validation -----------------------------------------------------
def test_ip_validation():
    assert validate_ip(" 203.0.113.45 ") == "203.0.113.45"
    assert validate_ip("2001:DB8::25") == "2001:db8::25"
    for bad in ["999.1.1.1", "abc", "1.2.3", ""]:
        with pytest.raises(ValueError):
            validate_ip(bad)


# ---- auth log ----------------------------------------------------------
def test_auth_log_failed_and_accepted():
    pr = parse_auth_log(f"{ISO_FAIL}\n{ISO_OK}\n", "a.log")
    assert pr.total == 2 and not pr.rejected
    f, a = pr.records[0].fields, pr.records[1].fields
    assert (f["username"], f["source_ip"], f["event_type"], f["result"]) == ("admin", "203.0.113.45", "login_failure", "failure")
    assert (a["username"], a["event_type"], a["result"]) == ("alice", "login_success", "success")
    assert pr.records[0].original == ISO_FAIL and pr.records[0].source_line == 1 and pr.records[1].source_line == 2


def test_auth_log_invalid_user_phrase():
    line = "2026-03-14T10:00:00+00:00 h sshd[1]: Failed password for invalid user bob from 192.0.2.1 port 1 ssh2"
    assert parse_auth_log(line, "a.log").records[0].fields["username"] == "bob"


def test_auth_log_malformed_line_rejected_with_line_number():
    pr = parse_auth_log(f"{ISO_FAIL}\ngarbage ### line\n{ISO_OK}\n", "a.log")
    assert pr.total == 3 and len(pr.rejected) == 1
    assert pr.rejected[0].source_line == 2 and pr.rejected[0].original == "garbage ### line"
    assert "supported" in pr.rejected[0].error


def test_auth_log_invalid_ip_rejected():
    line = "2026-03-14T10:00:00+00:00 h sshd[1]: Failed password for bob from 999.1.1.1 port 1 ssh2"
    pr = parse_auth_log(line, "a.log")
    assert len(pr.rejected) == 1 and "invalid IP" in pr.rejected[0].error


def test_auth_log_comments_and_blanks_counted_not_silent():
    pr = parse_auth_log(f"# comment\n\n{ISO_FAIL}\n", "a.log")
    assert pr.skipped_lines == 2 and pr.total == 1


def test_auth_log_error_event_has_no_invented_user_or_ip():
    line = "2026-03-14T11:00:00+00:00 h kernel: ERROR: I/O error on device sda1"
    f = parse_auth_log(line, "a.log").records[0].fields
    assert f["event_type"] == "system_error" and f["username"] is None and f["source_ip"] is None


def test_classic_syslog_uses_explicit_year_and_timezone():
    line = "Mar 14 10:15:00 host sshd[1]: Failed password for admin from 203.0.113.45 port 1 ssh2"
    pr = parse_auth_log(line, "a.log", parse_tz_offset("+05:30"), 2026)
    assert pr.records[0].fields["timestamp"].isoformat() == "2026-03-14T04:45:00+00:00"


def test_classic_syslog_impossible_date_rejected():
    line = "Feb 30 10:15:00 host sshd[1]: Failed password for admin from 203.0.113.45 port 1 ssh2"
    assert len(parse_auth_log(line, "a.log", syslog_year=2026).rejected) == 1


def test_control_characters_removed_from_fields():
    line = "2026-03-14T10:00:00+00:00 h sshd[1]: Failed password for ad\x1bmin from 192.0.2.1 port 1 ssh2"
    assert "\x1b" not in parse_auth_log(line, "a.log").records[0].fields["username"]


# ---- CSV ---------------------------------------------------------------
CSV_HEAD = "timestamp,username,source_ip,event_type,result,message\n"


def test_csv_valid_rows_and_line_numbers():
    pr = parse_csv(CSV_HEAD + "2026-03-14T10:00:00Z,alice,192.0.2.1,login_success,success,ok\n", "e.csv")
    assert pr.total == 1 and pr.records[0].source_line == 2
    assert pr.records[0].fields["username"] == "alice"


def test_csv_header_case_and_column_order_flexible():
    pr = parse_csv("Result,TIMESTAMP,Username\nfailure,2026-03-14T10:00:00Z,bob\n", "e.csv")
    f = pr.records[0].fields
    assert f["result"] == "failure" and f["username"] == "bob" and f["source_ip"] is None


def test_csv_missing_timestamp_column_is_fatal():
    pr = parse_csv("username,source_ip\nalice,192.0.2.1\n", "e.csv")
    assert pr.fatal_error and "timestamp" in pr.fatal_error


def test_csv_missing_timestamp_value_rejected_not_invented():
    pr = parse_csv(CSV_HEAD + ",alice,192.0.2.1,login_success,success,x\n", "e.csv")
    assert len(pr.rejected) == 1 and "timestamp" in pr.rejected[0].error


def test_csv_wrong_field_count_rejected():
    pr = parse_csv(CSV_HEAD + "2026-03-14T10:00:00Z,alice\n", "e.csv")
    assert len(pr.rejected) == 1 and "fields" in pr.rejected[0].error


def test_csv_invalid_ip_rejected_empty_ip_allowed():
    pr = parse_csv(CSV_HEAD + "2026-03-14T10:00:00Z,a,999.9.9.9,x,y,m\n2026-03-14T10:00:01Z,b,,x,y,m\n", "e.csv")
    assert len(pr.rejected) == 1 and "invalid IP" in pr.rejected[0].error
    assert pr.accepted[0].fields["source_ip"] is None


def test_csv_naive_timestamp_assumed_timezone():
    pr = parse_csv(CSV_HEAD + "2026-03-14 10:00:00,a,,x,y,m\n", "e.csv", parse_tz_offset("+05:30"))
    assert pr.records[0].fields["timestamp"].isoformat() == "2026-03-14T04:30:00+00:00"


def test_csv_quoted_comma_and_original_preserved():
    row = '2026-03-14T10:00:00Z,a,192.0.2.1,x,y,"hello, world"'
    pr = parse_csv(CSV_HEAD + row + "\n", "e.csv")
    assert pr.records[0].fields["message"] == "hello, world" and pr.records[0].original == row


# ---- JSON --------------------------------------------------------------
REC = {"timestamp": "2026-03-14T10:00:00Z", "username": "alice", "source_ip": "192.0.2.1",
       "event_type": "login_success", "result": "success"}


def test_json_array_and_record_numbers():
    pr = parse_json(json.dumps([REC, REC]), "e.json")
    assert pr.total == 2 and [r.source_line for r in pr.records] == [1, 2]


def test_json_events_wrapper_object():
    assert parse_json(json.dumps({"_notice": "x", "events": [REC]}), "e.json").total == 1


def test_json_lines_with_bad_line():
    text = json.dumps(REC) + "\n{not json}\n" + json.dumps(REC) + "\n"
    pr = parse_json(text, "e.jsonl.json")
    assert pr.total == 3 and len(pr.rejected) == 1 and pr.rejected[0].source_line == 2


def test_json_non_object_record_rejected():
    pr = parse_json(json.dumps([REC, 5, "x"]), "e.json")
    assert len(pr.rejected) == 2


def test_json_missing_timestamp_and_invalid_ip_rejected():
    bad_ts = {k: v for k, v in REC.items() if k != "timestamp"}
    bad_ip = {**REC, "source_ip": "300.1.1.1"}
    pr = parse_json(json.dumps([bad_ts, bad_ip]), "e.json")
    assert len(pr.rejected) == 2


def test_json_nested_value_rejected():
    pr = parse_json(json.dumps([{**REC, "username": {"x": 1}}]), "e.json")
    assert len(pr.rejected) == 1


def test_json_garbage_is_rejected_visibly_not_dropped():
    pr = parse_json("%%% not json at all", "e.json")
    assert pr.total == 1 and len(pr.rejected) == 1 and pr.rejected[0].original == "%%% not json at all"


def test_json_scalar_document_fatal():
    assert parse_json("42", "e.json").fatal_error


# ---- dispatcher --------------------------------------------------------
def test_parse_file_dispatch_by_extension():
    assert parse_file("a.log", (ISO_FAIL + "\n").encode()).fmt == "auth_log"
    assert parse_file("a.csv", (CSV_HEAD).encode()).fmt == "csv"
    assert parse_file("a.json", json.dumps([REC]).encode()).fmt == "json"


def test_parse_file_unsupported_extension_empty_and_oversize(monkeypatch):
    assert "unsupported" in parse_file("a.exe", b"MZ").fatal_error
    assert "empty" in parse_file("a.log", b"   \n").fatal_error
    monkeypatch.setattr(config, "MAX_UPLOAD_MB", 0)
    assert "limit" in parse_file("a.log", b"x").fatal_error


def test_parse_file_handles_bom_and_bad_utf8():
    data = b"\xef\xbb\xbf" + ISO_FAIL.encode() + b"\n\xff\xfe broken bytes\n"
    pr = parse_file("a.log", data)
    assert pr.total == 2 and len(pr.rejected) == 1


def test_path_traversal_in_filename_is_stripped():
    assert parse_file("../../etc/passwd.log", ISO_FAIL.encode()).source_file == "passwd.log"
