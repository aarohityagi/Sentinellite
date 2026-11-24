"""Integration tests: import -> store -> detect -> audit, using temporary databases."""
import audit_integrity as audit
import config
import database as dbm
import services
from database import AlertFilter

HEAD = "timestamp,username,source_ip,event_type,result,message\n"


def _csv(rows):
    return (HEAD + "".join(rows)).encode()


def _fail(sec, user="admin", ip="203.0.113.45"):
    return f"2026-03-14T10:00:{sec:02d}Z,{user},{ip},login_failure,failure,x\n"


def _alerts(db, **kw):
    with db.connect() as c:
        return dbm.query_alerts(c, AlertFilter(**kw) if kw else None)


def _verify(db):
    with db.connect() as c:
        return audit.verify_chain(c)


def test_demo_dataset_triggers_expected_rules(db):
    summaries = services.load_demo(db)
    assert {s.source_file for s in summaries} == {"sample_auth.log", "sample_events.json", "sample_events.csv"}
    rules = {a["rule_id"] for a in _alerts(db)}
    assert rules == {"AUTH-001", "AUTH-002", "LOG-001", "SYS-001"}
    a1 = next(a for a in _alerts(db) if a["rule_id"] == "AUTH-001")
    assert (a1["username"], a1["source_ip"], len(a1["supporting_event_ids"])) == ("admin", "203.0.113.45", 5)
    a2 = next(a for a in _alerts(db) if a["rule_id"] == "AUTH-002")
    assert len(a2["supporting_event_ids"]) == 6
    assert sum(1 for a in _alerts(db) if a["rule_id"] == "LOG-001") == 3          # one per file with rejects
    assert _verify(db).valid


def test_demo_has_malformed_records_preserved(db):
    services.load_demo(db)
    with db.connect() as c:
        rejects = dbm.all_rejects(c)
    assert len(rejects) == 4 and all(r["reason"] and r["original_record"] for r in rejects)


def test_repeated_import_is_idempotent_for_events_and_alerts(db):
    services.load_demo(db)
    with db.connect() as c:
        events_before, alerts_before = dbm.count_events(c), len(dbm.query_alerts(c))
    again = services.load_demo(db)
    assert sum(s.new_events for s in again) == 0 and sum(s.duplicate_events for s in again) == sum(
        s.parsed_records for s in again)
    with db.connect() as c:
        assert dbm.count_events(c) == events_before and len(dbm.query_alerts(c)) == alerts_before


def test_same_file_twice_reports_duplicates(db):
    data = _csv([_fail(i) for i in range(5)])
    first = services.import_file(db, "burst.csv", data)
    second = services.import_file(db, "burst.csv", data)
    assert (first.new_events, first.duplicate_events, first.new_alerts) == (5, 0, 1)
    assert (second.new_events, second.duplicate_events, second.new_alerts) == (0, 5, 0)
    assert len(_alerts(db, rule_ids=["AUTH-001"])) == 1


def test_import_statistics(db):
    data = _csv([_fail(1), "garbage,row\n", "2026-03-14T10:00:05Z,a,999.1.1.1,x,y,m\n", "\n"])
    s = services.import_file(db, "mixed.csv", data)
    assert (s.total_records, s.parsed_records, s.rejected_records, s.skipped_lines) == (3, 1, 2, 1)
    assert (s.new_events, s.new_rejects) == (1, 2)
    with db.connect() as c:
        batch = dbm.list_batches(c)[0]
    assert batch["total_records"] == 3 and batch["rejected_records"] == 2 and len(batch["file_sha256"]) == 64


def test_out_of_order_imports_still_detect_once(db):
    services.import_file(db, "late.csv", _csv([_fail(i) for i in (30, 40, 50)]))       # later events first
    assert _alerts(db, rule_ids=["AUTH-001"]) == []
    services.import_file(db, "early.csv", _csv([_fail(i) for i in (0, 10)]))           # earlier events arrive afterwards
    assert len(_alerts(db, rule_ids=["AUTH-001"])) == 1


def test_late_arriving_event_does_not_duplicate_existing_alert(db):
    services.import_file(db, "main.csv", _csv([_fail(i) for i in (10, 20, 30, 40, 50)]))
    services.import_file(db, "extra.csv", _csv([_fail(0)]))                             # earlier first-event of the burst
    assert len(_alerts(db, rule_ids=["AUTH-001"])) == 1


def test_naive_timestamps_converted_using_explicit_timezone(db):
    services.import_file(db, "tz.csv", _csv(["2026-03-14 10:00:00,a,,x,y,m\n"]), tz_text="+05:30", detect=False)
    with db.connect() as c:
        assert dbm.query_events(c)[0]["timestamp_utc"] == "2026-03-14T04:30:00.000000Z"


def test_bad_timezone_and_fatal_files_write_nothing(db):
    bad_tz = services.import_file(db, "x.csv", _csv([_fail(1)]), tz_text="Mars")
    no_header = services.import_file(db, "y.csv", b"a,b\n1,2\n")
    unsupported = services.import_file(db, "z.exe", b"MZ")
    assert bad_tz.error and no_header.error and unsupported.error
    with db.connect() as c:
        assert dbm.count_events(c) == 0 and dbm.list_batches(c) == [] and audit.list_audit_records(c) == []


def test_preview_does_not_touch_database(db):
    pr, events, rejects = services.preview_file("p.csv", _csv([_fail(1), "bad\n"]))
    assert len(events) == 1 and len(rejects) == 1
    with db.connect() as c:
        assert dbm.count_events(c) == 0


def test_every_import_and_alert_writes_audit_records(db):
    services.import_file(db, "burst.csv", _csv([_fail(i) for i in range(5)]))
    with db.connect() as c:
        actions = [r["action"] for r in audit.list_audit_records(c)]
    assert actions == ["IMPORT_BATCH", "ALERT_CREATED"] and _verify(db).valid


def test_review_alert_updates_status_and_audits(db):
    services.import_file(db, "burst.csv", _csv([_fail(i) for i in range(5)]))
    alert = _alerts(db)[0]
    assert services.review_alert(db, alert["alert_id"]) is True
    assert services.review_alert(db, alert["alert_id"]) is False                         # already reviewed
    assert services.review_alert(db, "ALR-doesnotexist") is False
    assert _alerts(db, statuses=["Reviewed"])[0]["alert_id"] == alert["alert_id"]
    with db.connect() as c:
        last = audit.list_audit_records(c)[-1]
        assert (last["action"], last["record_id"]) == ("ALERT_REVIEWED", alert["alert_id"])
    assert _verify(db).valid


def test_configurable_rules_via_run_detection(db):
    services.import_file(db, "few.csv", _csv([_fail(i) for i in (0, 10, 20)]))
    assert _alerts(db, rule_ids=["AUTH-001"]) == []
    created = services.run_detection(db, {"AUTH-001": {"threshold": 3}})
    assert [a["rule_id"] for a in created] == ["AUTH-001"]


def test_tamper_demo_runs_on_copies_and_leaves_real_db_untouched(db):
    services.load_demo(db)
    results = services.tamper_demo(db)
    assert [r["chain_check"].valid for r in results] == [False, False, True]             # truncation passes plain chain check
    assert [r["checkpoint_check"].valid for r in results] == [False, False, False]       # checkpoint catches all three
    assert _verify(db).valid


def test_tamper_demo_needs_enough_records(db):
    assert services.tamper_demo(db) is None


def test_backup_is_audited_and_restorable(db, tmp_path):
    services.load_demo(db)
    dest = services.backup_database(db, tmp_path / "backups")
    assert dest.exists()
    with dbm.Database(dest).connect() as c:
        assert dbm.count_events(c) > 0
    with db.connect() as c:
        assert audit.list_audit_records(c)[-1]["action"] == "DATABASE_BACKUP"


def test_sample_files_exist_and_are_labelled_synthetic():
    for f in config.SAMPLE_DIR.iterdir():
        assert "SYNTHETIC" in f.read_text(encoding="utf-8").upper()
