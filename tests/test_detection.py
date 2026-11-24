import random
from datetime import datetime, timedelta, timezone

import config
import detection_rules as dr
from helpers import BASE, make_event, seconds

RULES = config.merged_rules()
A1, A2, S1 = RULES["AUTH-001"], RULES["AUTH-002"], RULES["SYS-001"]


# ---- AUTH-001 ----------------------------------------------------------
def test_auth001_triggers_at_threshold():
    alerts = dr.detect_auth_001(seconds(0, 25, 50, 75, 100), A1)
    assert len(alerts) == 1
    a = alerts[0]
    assert (a["rule_id"], a["username"], a["source_ip"], a["severity"]) == ("AUTH-001", "admin", "203.0.113.45", "High")
    assert len(a["supporting_event_ids"]) == 5 and "indicator" in a["explanation"] and "investigation" in a["explanation"]


def test_auth001_four_failures_do_not_trigger():
    assert dr.detect_auth_001(seconds(0, 20, 40, 60), A1) == []


def test_auth001_window_boundary_inclusive_120s_exclusive_121s():
    assert len(dr.detect_auth_001(seconds(0, 30, 60, 90, 120), A1)) == 1
    assert dr.detect_auth_001(seconds(0, 30, 60, 90, 121), A1) == []


def test_auth001_requires_same_user_and_ip():
    mixed = [make_event(1, BASE, ip="192.0.2.1"), make_event(2, BASE + timedelta(seconds=10), ip="192.0.2.2"),
             make_event(3, BASE + timedelta(seconds=20), user="bob"), make_event(4, BASE + timedelta(seconds=30)),
             make_event(5, BASE + timedelta(seconds=40))]
    assert dr.detect_auth_001(mixed, A1) == []


def test_auth001_ignores_events_without_username_or_ip():
    evs = [make_event(i, BASE + timedelta(seconds=i), user=None) for i in range(1, 7)]
    assert dr.detect_auth_001(evs, A1) == []
    evs = [make_event(i, BASE + timedelta(seconds=i), ip=None) for i in range(1, 7)]
    assert dr.detect_auth_001(evs, A1) == []


def test_auth001_configurable_threshold_and_window():
    evs = seconds(0, 100, 200)
    assert dr.detect_auth_001(evs, A1) == []
    assert len(dr.detect_auth_001(evs, {**A1, "threshold": 3, "window_seconds": 300})) == 1


def test_auth001_events_arriving_out_of_order():
    evs = seconds(0, 25, 50, 75, 100)
    shuffled = evs[:]
    random.Random(7).shuffle(shuffled)
    assert [a["supporting_event_ids"] for a in dr.detect_auth_001(shuffled, A1)] == \
           [a["supporting_event_ids"] for a in dr.detect_auth_001(evs, A1)]


def test_auth001_window_spanning_midnight_utc():
    start = datetime(2026, 3, 14, 23, 59, 0, tzinfo=timezone.utc)
    evs = [make_event(i, start + timedelta(seconds=30 * i)) for i in range(5)]  # 23:59:00 .. 00:01:00 next day
    assert evs[0]["timestamp_utc"][:10] != evs[-1]["timestamp_utc"][:10]
    assert len(dr.detect_auth_001(evs, A1)) == 1


def test_auth001_two_separate_bursts_two_alerts():
    evs = seconds(0, 10, 20, 30, 40, 3600, 3610, 3620, 3630, 3640)
    assert len(dr.detect_auth_001(evs, A1)) == 2


# ---- AUTH-002 ----------------------------------------------------------
def _fails_then_success(n_fail, gap=60, success_after=60):
    evs = [make_event(i, BASE + timedelta(seconds=i * gap)) for i in range(n_fail)]
    evs.append(make_event(99, BASE + timedelta(seconds=(n_fail - 1) * gap + success_after), etype="login_success", result="success"))
    return evs


def test_auth002_success_after_repeated_failures():
    alerts = dr.detect_auth_002(_fails_then_success(3), A2)
    assert len(alerts) == 1 and alerts[0]["severity"] == "Critical"
    assert alerts[0]["supporting_event_ids"][-1] == "EVT-0099" and len(alerts[0]["supporting_event_ids"]) == 4


def test_auth002_not_triggered_below_threshold_or_outside_window():
    assert dr.detect_auth_002(_fails_then_success(2), A2) == []
    assert dr.detect_auth_002(_fails_then_success(3, success_after=3000), A2) == []


def test_auth002_different_ip_does_not_count():
    evs = _fails_then_success(3)
    evs[-1]["source_ip"] = "192.0.2.99"
    assert dr.detect_auth_002(evs, A2) == []


def test_auth002_failures_before_an_earlier_success_do_not_count():
    evs = [make_event(1, BASE), make_event(2, BASE + timedelta(seconds=10)), make_event(3, BASE + timedelta(seconds=20)),
           make_event(4, BASE + timedelta(seconds=30), etype="login_success", result="success"),
           make_event(5, BASE + timedelta(seconds=60), etype="login_success", result="success")]
    alerts = dr.detect_auth_002(evs, A2)
    assert len(alerts) == 1 and alerts[0]["supporting_event_ids"][-1] == "EVT-0004"


def test_auth002_across_midnight_and_out_of_order():
    start = datetime(2026, 3, 14, 23, 58, 0, tzinfo=timezone.utc)
    evs = [make_event(i, start + timedelta(seconds=40 * i)) for i in range(3)]
    evs.append(make_event(9, start + timedelta(seconds=40 * 3), etype="login_success", result="success"))
    random.Random(3).shuffle(evs)
    assert len(dr.detect_auth_002(evs, A2)) == 1


# ---- SYS-001 -----------------------------------------------------------
def _errors(*offs):
    return [make_event(i, BASE + timedelta(seconds=o), user=None, ip=None, etype="system_error", result="error")
            for i, o in enumerate(offs, 1)]


def test_sys001_threshold_and_window():
    assert len(dr.detect_sys_001(_errors(0, 50, 100, 150, 200), S1)) == 1
    assert dr.detect_sys_001(_errors(0, 50, 100, 150), S1) == []
    assert dr.detect_sys_001(_errors(0, 100, 200, 300, 301), S1) == []   # last one is 301 s after the first


def test_sys001_counts_result_error_with_custom_type():
    evs = [make_event(i, BASE + timedelta(seconds=i), user=None, ip=None, etype="db_timeout", result="error") for i in range(5)]
    assert len(dr.detect_sys_001(evs, S1)) == 1


# ---- LOG-001 -----------------------------------------------------------
def test_log001_one_alert_per_file_with_reject_ids():
    rejects = [{"reject_id": "REJ-a", "source_file": "x.log", "reason": "bad line"},
               {"reject_id": "REJ-b", "source_file": "x.log", "reason": "bad line"},
               {"reject_id": "REJ-c", "source_file": "y.csv", "reason": "invalid IP address '1'"}]
    alerts = dr.detect_log_001(rejects)
    assert len(alerts) == 2
    x = next(a for a in alerts if "x.log" in a["explanation"])
    assert x["supporting_event_ids"] == ["REJ-a", "REJ-b"] and x["rule_id"] == "LOG-001"
    assert dr.detect_log_001([]) == []


def test_disabled_rule_is_skipped():
    rules = config.merged_rules({"AUTH-001": {"enabled": False}})
    out = dr.detect_all(seconds(0, 10, 20, 30, 40), [], rules)
    assert all(a["rule_id"] != "AUTH-001" for a in out)


# ---- duplicate suppression --------------------------------------------
def _as_stored(cands):
    return [{**c, "alert_id": "x"} for c in cands]


def test_rerunning_detection_creates_no_duplicates():
    cands = dr.detect_auth_001(seconds(0, 25, 50, 75, 100), A1)
    assert dr.filter_duplicates(cands, _as_stored(cands)) == []


def test_late_arriving_earlier_event_does_not_create_overlapping_alert():
    first = dr.detect_auth_001(seconds(10, 35, 60, 85, 110), A1)
    extended = seconds(10, 35, 60, 85, 110) + [make_event(50, BASE)]   # an earlier failure arrives later
    again = dr.detect_auth_001(extended, A1)
    assert again[0]["dedup_key"] != first[0]["dedup_key"]               # window start changed...
    assert dr.filter_duplicates(again, _as_stored(first)) == []         # ...but overlap suppression holds


def test_distinct_bursts_are_not_suppressed():
    first = dr.detect_auth_001(seconds(0, 10, 20, 30, 40), A1)
    both = dr.detect_auth_001(seconds(0, 10, 20, 30, 40, 5000, 5010, 5020, 5030, 5040), A1)
    assert len(dr.filter_duplicates(both, _as_stored(first))) == 1
