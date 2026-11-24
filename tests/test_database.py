import sqlite3
from contextlib import closing
from datetime import timedelta

import pytest

import database as dbm
from helpers import BASE, make_event
from database import AlertFilter, Database, EventFilter


def _store(db, events, batch="BATCH-t"):
    with db.transaction() as conn:
        conn.execute("INSERT OR IGNORE INTO import_batches VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (batch, "t.log", "0" * 64, "auth_log", "UTC", "2026-03-14T00:00:00.000000Z", 0, 0, 0, 0, 0, 0, 0))
        return dbm.insert_events(conn, events, batch)


def test_database_and_tables_created_automatically(tmp_path):
    path = tmp_path / "nested" / "new.db"
    Database(path)
    assert path.exists()
    with closing(sqlite3.connect(path)) as raw:
        names = {r[0] for r in raw.execute("SELECT name FROM sqlite_master WHERE type IN ('table','index')")}
    assert {"events", "alerts", "audit_records", "import_batches", "rejected_records", "idx_events_time"} <= names


def test_persistence_across_instances(tmp_path):
    path = tmp_path / "p.db"
    _store(Database(path), [make_event(1, BASE)])
    with Database(path).connect() as conn:
        assert dbm.count_events(conn) == 1


def test_duplicate_events_ignored_and_counted(db):
    ev = make_event(1, BASE)
    assert _store(db, [ev]) == (1, 0)
    assert _store(db, [ev]) == (0, 1)


def test_filters_by_user_ip_type_severity_time(db):
    _store(db, [make_event(1, BASE, user="alice", ip="192.0.2.1", etype="login_success", result="success"),
                make_event(2, BASE + timedelta(hours=2), user="bob", ip="192.0.2.2"),
                make_event(3, BASE + timedelta(hours=4), user="bob", ip="192.0.2.3")])
    with db.connect() as c:
        assert dbm.count_events(c, EventFilter(usernames=["bob"])) == 2
        assert dbm.count_events(c, EventFilter(source_ips=["192.0.2.1"])) == 1
        assert dbm.count_events(c, EventFilter(event_types=["login_failure"])) == 2
        assert dbm.count_events(c, EventFilter(severities=["Low"])) == 3
        assert dbm.count_events(c, EventFilter(results=["success"])) == 1
        rng = EventFilter(start_utc="2026-03-14T11:00:00.000000Z", end_utc="2026-03-14T13:00:00.000000Z")
        assert [e["event_id"] for e in dbm.query_events(c, rng)] == ["EVT-0002"]
        assert dbm.count_events(c, EventFilter(usernames=["bob"], source_ips=["192.0.2.3"])) == 1


def test_text_search_treats_percent_and_underscore_literally(db):
    a, b = make_event(1, BASE), make_event(2, BASE)
    a["original_message"], b["original_message"] = "disk 100% full", "disk 1000 full"
    _store(db, [a, b])
    with db.connect() as c:
        assert [e["event_id"] for e in dbm.query_events(c, EventFilter(text="100%"))] == ["EVT-0001"]


def test_sql_injection_attempt_is_inert(db):
    _store(db, [make_event(1, BASE)])
    with db.connect() as c:
        assert dbm.count_events(c, EventFilter(usernames=["x' OR '1'='1"])) == 0
        assert dbm.count_events(c, EventFilter(text="'; DROP TABLE events; --")) == 0
        assert dbm.count_events(c) == 1
        with pytest.raises(ValueError):
            dbm.query_events(c, None, order="timestamp_utc; DROP TABLE events")
        with pytest.raises(ValueError):
            dbm.distinct_values(c, "event_id; DROP TABLE events")


def test_transaction_rolls_back_on_error(db):
    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            conn.execute("INSERT INTO import_batches VALUES ('B','f','h','auth_log','UTC','t',0,0,0,0,0,0,0)")
            raise RuntimeError("boom")
    with db.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM import_batches").fetchone()[0] == 0


def test_alert_insert_dedup_and_filters_and_review(db):
    base = {"alert_id": "ALR-1", "rule_id": "AUTH-001", "rule_name": "n", "severity": "High", "detected_at_utc": "2026-03-14T12:00:00.000000Z",
            "username": "u", "source_ip": "1.1.1.1", "explanation": "e", "supporting_event_ids": ["EVT-1", "EVT-2"],
            "window_start_utc": None, "window_end_utc": None, "dedup_key": "k1"}
    with db.transaction() as c:
        assert dbm.insert_alert(c, base) is True
        assert dbm.insert_alert(c, {**base, "alert_id": "ALR-2"}) is False        # same dedup_key
        assert dbm.insert_alert(c, {**base, "alert_id": "ALR-3", "dedup_key": "k3", "severity": "Low", "rule_id": "SYS-001"})
    with db.connect() as c:
        assert len(dbm.query_alerts(c)) == 2
        assert [a["alert_id"] for a in dbm.query_alerts(c, AlertFilter(severities=["High"]))] == ["ALR-1"]
        assert dbm.get_alert(c, "ALR-1")["supporting_event_ids"] == ["EVT-1", "EVT-2"]
        assert dbm.query_alerts(c, AlertFilter(statuses=["Reviewed"])) == []
    with db.transaction() as c:
        assert dbm.mark_alert_reviewed(c, "ALR-1", "2026-03-14T13:00:00.000000Z") is True
        assert dbm.mark_alert_reviewed(c, "ALR-1", "x") is False                  # already reviewed
    with db.connect() as c:
        assert dbm.query_alerts(c, AlertFilter(statuses=["Reviewed"]))[0]["reviewed_at_utc"]
        # ALR-1 and ALR-3 (cloned from the same base) both reference EVT-1
        assert {a["alert_id"] for a in dbm.alerts_for_event(c, "EVT-1")} == {"ALR-1", "ALR-3"}
        assert dbm.alerts_for_event(c, "EVT-9") == []
        assert dbm.alerts_for_event(c, "EVT-") == []        # partial ids must not match (quoted-id match)


def test_audit_table_triggers_block_update_and_delete(db):
    import audit_integrity as audit
    with db.transaction() as c:
        audit.append_audit(c, "TEST", "r1")
    with db.connect() as c:
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("UPDATE audit_records SET action='x'")
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("DELETE FROM audit_records")


def test_backup_creates_readable_copy(db, tmp_path):
    _store(db, [make_event(1, BASE)])
    dest = db.backup_to(tmp_path / "bk" / "copy.db")
    with Database(dest).connect() as c:
        assert dbm.count_events(c) == 1


def test_events_over_time_and_overview_stats(db):
    _store(db, [make_event(1, BASE), make_event(2, BASE + timedelta(minutes=5)), make_event(3, BASE + timedelta(hours=3))])
    with db.connect() as c:
        assert dbm.events_over_time(c, None, "hour") == [("2026-03-14T10", 2), ("2026-03-14T13", 1)]
        assert dbm.events_over_time(c, None, "day") == [("2026-03-14", 3)]
        s = dbm.overview_stats(c)
        assert s["total_events"] == 3 and s["failed_auth_events"] == 3 and s["total_alerts"] == 0
