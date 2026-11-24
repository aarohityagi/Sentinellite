"""Transparent, explainable detection rules.

All functions here are PURE: they take event dicts (and rule parameters) and
return alert candidates. No database or UI access, which makes them easy to
test and to explain.

Design notes
------------
* All comparisons use timezone-aware UTC datetimes, so events spanning
  midnight, month ends or different source time zones compare correctly.
* Events are sorted by (time, id) before analysis, so the order in which
  files were imported (out-of-order arrival) does not change the result.
* Alerts are *indicators requiring investigation*, never confirmed attacks.
* Duplicate prevention: every candidate has a deterministic dedup_key, and
  filter_duplicates() also suppresses overlapping windows. Re-running the rules
  over the same data produces no new alerts.
  Known limitation: if later-imported events extend an existing window, the
  existing alert is kept as-is (its supporting list is not rewritten).

Rules
-----
AUTH-001  >= threshold failed logins for one username+IP within window_seconds.
AUTH-002  A successful login preceded by >= failed_threshold failures (since the
          last success) for the same username+IP within window_seconds.
LOG-001   Malformed / rejected records (one alert per source file).
SYS-001   >= threshold error events (any user/IP) within window_seconds.
Events missing a username or source IP cannot be attributed, so AUTH rules skip them.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from normalizer import fmt_utc, parse_utc_text

RULE_NAMES = {
    "AUTH-001": "Repeated failed authentication attempts",
    "AUTH-002": "Successful authentication after repeated failures",
    "LOG-001": "Malformed or rejected log records",
    "SYS-001": "Elevated system error rate",
}
RULE_SEVERITY = {"AUTH-001": "High", "AUTH-002": "Critical", "LOG-001": "Medium", "SYS-001": "Medium"}
_OVERLAP_SUPPRESSED_RULES = {"AUTH-001", "SYS-001"}
_DISCLAIMER = "This is an indicator that requires investigation, not a confirmed attack."


def _key(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def _clusters(items: list[tuple[datetime, str]], threshold: int, window: timedelta):
    """Greedy, deterministic clustering over time-sorted (datetime, id) items.

    A cluster starts at item i and contains every following item within
    `window` of item i (inclusive). It is reported if it holds >= threshold
    items, after which scanning resumes after the cluster.
    """
    out = []
    i, n = 0, len(items)
    while i < n:
        k = i
        while k + 1 < n and items[k + 1][0] - items[i][0] <= window:
            k += 1
        if k - i + 1 >= threshold:
            out.append(items[i:k + 1])
            i = k + 1
        else:
            i += 1
    return out


def _candidate(rule_id: str, *, username, source_ip, explanation: str, ids: list[str],
               start: datetime | None, end: datetime | None, key: str, severity: str | None = None) -> dict:
    return {
        "rule_id": rule_id,
        "rule_name": RULE_NAMES[rule_id],
        "severity": severity or RULE_SEVERITY[rule_id],
        "username": username,
        "source_ip": source_ip,
        "explanation": explanation,
        "supporting_event_ids": ids,
        "window_start_utc": fmt_utc(start) if start else None,
        "window_end_utc": fmt_utc(end) if end else None,
        "dedup_key": key,
    }


def _fmt_short(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
def detect_auth_001(events: list[dict], cfg: dict) -> list[dict]:
    threshold, window = int(cfg["threshold"]), timedelta(seconds=int(cfg["window_seconds"]))
    groups: dict[tuple[str, str], list[tuple[datetime, str]]] = defaultdict(list)
    for e in events:
        if e["event_type"] == "login_failure" and e.get("username") and e.get("source_ip"):
            groups[(e["username"], e["source_ip"])].append((parse_utc_text(e["timestamp_utc"]), e["event_id"]))
    out = []
    for (user, ip), items in sorted(groups.items()):
        items.sort()
        for cl in _clusters(items, threshold, window):
            start, end = cl[0][0], cl[-1][0]
            ids = [i for _, i in cl]
            out.append(_candidate(
                "AUTH-001", username=user, source_ip=ip, ids=ids, start=start, end=end,
                key=_key("AUTH-001", user, ip, ids[0]),
                explanation=(f"{len(ids)} failed authentication events for username '{user}' from {ip} between "
                             f"{_fmt_short(start)} and {_fmt_short(end)} (rule: {threshold} or more within "
                             f"{int(window.total_seconds())} seconds). {_DISCLAIMER}")))
    return out


def detect_auth_002(events: list[dict], cfg: dict) -> list[dict]:
    need, window = int(cfg["failed_threshold"]), timedelta(seconds=int(cfg["window_seconds"]))
    groups: dict[tuple[str, str], list[tuple[datetime, int, str]]] = defaultdict(list)
    for e in events:
        if e.get("username") and e.get("source_ip") and e["event_type"] in ("login_failure", "login_success"):
            kind = 0 if e["event_type"] == "login_failure" else 1  # failures sort before successes on ties
            groups[(e["username"], e["source_ip"])].append((parse_utc_text(e["timestamp_utc"]), kind, e["event_id"]))
    out = []
    for (user, ip), items in sorted(groups.items()):
        items.sort()
        for idx, (t, kind, eid) in enumerate(items):
            if kind != 1:
                continue
            fails: list[tuple[datetime, str]] = []
            j = idx - 1
            while j >= 0 and items[j][1] == 0 and t - items[j][0] <= window:
                fails.append((items[j][0], items[j][2]))
                j -= 1
            if len(fails) >= need:
                fails.reverse()
                ids = [i for _, i in fails] + [eid]
                out.append(_candidate(
                    "AUTH-002", username=user, source_ip=ip, ids=ids, start=fails[0][0], end=t,
                    key=_key("AUTH-002", user, ip, eid),
                    explanation=(f"Successful authentication for '{user}' from {ip} at {_fmt_short(t)}, preceded by "
                                 f"{len(fails)} failed attempts within {int(window.total_seconds())} seconds "
                                 f"(rule: {need} or more). Possible credential guessing or a legitimate user who "
                                 f"mistyped a password. {_DISCLAIMER}")))
    return out


def detect_sys_001(events: list[dict], cfg: dict) -> list[dict]:
    threshold, window = int(cfg["threshold"]), timedelta(seconds=int(cfg["window_seconds"]))
    items = sorted((parse_utc_text(e["timestamp_utc"]), e["event_id"]) for e in events
                   if e["event_type"] == "system_error" or e["result"] == "error")
    out = []
    for cl in _clusters(items, threshold, window):
        start, end = cl[0][0], cl[-1][0]
        ids = [i for _, i in cl]
        out.append(_candidate(
            "SYS-001", username=None, source_ip=None, ids=ids, start=start, end=end,
            key=_key("SYS-001", ids[0]),
            explanation=(f"{len(ids)} error events between {_fmt_short(start)} and {_fmt_short(end)} "
                         f"(rule: {threshold} or more within {int(window.total_seconds())} seconds). "
                         f"May indicate a failing service, hardware fault or a disruptive event. {_DISCLAIMER}")))
    return out


def detect_log_001(rejects: list[dict], cfg: dict | None = None) -> list[dict]:
    by_file: dict[str, list[dict]] = defaultdict(list)
    for r in rejects:
        by_file[r["source_file"]].append(r)
    out = []
    for fname, rows in sorted(by_file.items()):
        ids = sorted(r["reject_id"] for r in rows)
        reasons = Counter(r["reason"].split("'")[0].strip() for r in rows).most_common(3)
        reason_text = "; ".join(f"{n} x {why}" for why, n in reasons)
        out.append(_candidate(
            "LOG-001", username=None, source_ip=None, ids=ids, start=None, end=None,
            key=_key("LOG-001", fname, *ids),
            explanation=(f"{len(rows)} record(s) from '{fname}' were malformed or unsupported and were rejected "
                         f"during import ({reason_text}). Supporting IDs are rejected-record IDs. Corrupted or "
                         f"unexpected records can indicate log tampering, a faulty source or a format mismatch. "
                         f"{_DISCLAIMER}")))
    return out


# ---------------------------------------------------------------------------
def detect_all(events: list[dict], rejects: list[dict], rules: dict) -> list[dict]:
    candidates: list[dict] = []
    if rules["AUTH-001"].get("enabled", True):
        candidates += detect_auth_001(events, rules["AUTH-001"])
    if rules["AUTH-002"].get("enabled", True):
        candidates += detect_auth_002(events, rules["AUTH-002"])
    if rules["LOG-001"].get("enabled", True):
        candidates += detect_log_001(rejects, rules["LOG-001"])
    if rules["SYS-001"].get("enabled", True):
        candidates += detect_sys_001(events, rules["SYS-001"])
    return candidates


def filter_duplicates(candidates: list[dict], existing: list[dict]) -> list[dict]:
    """Drop candidates already represented by a stored alert.

    1. Same dedup_key -> duplicate.
    2. For window rules (AUTH-001, SYS-001): a stored alert for the same rule /
       username / IP that shares any supporting event -> overlapping duplicate
       (covers late-arriving events that change the first event of a window).
    """
    seen_keys = {a["dedup_key"] for a in existing}
    support: dict[tuple, set[str]] = defaultdict(set)
    for a in existing:
        if a["rule_id"] in _OVERLAP_SUPPRESSED_RULES:
            support[(a["rule_id"], a.get("username"), a.get("source_ip"))].update(a["supporting_event_ids"])
    fresh = []
    for c in candidates:
        if c["dedup_key"] in seen_keys:
            continue
        if c["rule_id"] in _OVERLAP_SUPPRESSED_RULES:
            bucket = support.get((c["rule_id"], c.get("username"), c.get("source_ip")), set())
            if bucket.intersection(c["supporting_event_ids"]):
                continue
        fresh.append(c)
        seen_keys.add(c["dedup_key"])
    return fresh
