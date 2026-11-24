"""SentinelLite - Offline Security Log Analyzer and Audit Dashboard (Streamlit UI).

Run:  streamlit run app.py --server.address 127.0.0.1
This module contains UI code only; workflows live in services.py.
Log-derived text is rendered with st.dataframe / st.code (never as HTML).
"""
from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone

import pandas as pd
import streamlit as st

import audit_integrity as audit
import config
import database as dbm
import report_export as rep
import services
from database import AlertFilter, Database, EventFilter
from normalizer import UNAVAILABLE_LABEL

st.set_page_config(page_title=config.APP_NAME, page_icon="🛡️", layout="wide")

st.markdown(
    """
    <style>
    [data-testid="stMetric"] {background:#131c2e;border:1px solid #23314d;padding:12px 16px;border-radius:10px;}
    [data-testid="stSidebar"] {border-right:1px solid #23314d;}
    h1, h2, h3 {letter-spacing:0.2px;}
    </style>
    """,
    unsafe_allow_html=True,
)

PAGES = ["Overview", "Import Logs", "Event Explorer", "Security Alerts", "Audit Integrity", "Reports"]
SEV_ICON = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Info": "⚪"}


@st.cache_resource
def get_db() -> Database:
    return Database(config.DB_PATH)


db = get_db()


# ---------------------------------------------------------------- helpers
def to_df(rows: list[dict], columns: list[str]) -> pd.DataFrame:
    df = pd.DataFrame(rows, columns=columns)
    return df.fillna(UNAVAILABLE_LABEL) if not df.empty else df


def sev_label(sev: str) -> str:
    return f"{SEV_ICON.get(sev, '')} {sev}"


def day_start(d: date) -> str:
    return f"{d.isoformat()}T00:00:00.000000Z"


def event_filter_ui(key: str) -> EventFilter:
    with db.connect() as conn:
        users = dbm.distinct_values(conn, "username")
        ips = dbm.distinct_values(conn, "source_ip")
        types = dbm.distinct_values(conn, "event_type")
        results = dbm.distinct_values(conn, "result")
        sevs = dbm.distinct_values(conn, "severity")
        lo, hi = dbm.time_span(conn)
    c1, c2, c3 = st.columns(3)
    sel_users = c1.multiselect("Username", users, key=f"{key}_u")
    sel_ips = c2.multiselect("Source IP", ips, key=f"{key}_ip")
    sel_types = c3.multiselect("Event type", types, key=f"{key}_t")
    c4, c5, c6 = st.columns(3)
    sel_results = c4.multiselect("Result", results, key=f"{key}_r")
    sel_sevs = c5.multiselect("Severity", sevs, key=f"{key}_s")
    text = c6.text_input("Search text (user, IP, original record, event ID)", key=f"{key}_q")
    start = end = None
    if lo and st.checkbox("Filter by date range (UTC)", key=f"{key}_d"):
        d_lo, d_hi = date.fromisoformat(lo[:10]), date.fromisoformat(hi[:10])
        picked = st.date_input("UTC date range", value=(d_lo, d_hi), min_value=d_lo, max_value=d_hi, key=f"{key}_dr")
        if isinstance(picked, (tuple, list)) and len(picked) == 2:
            start, end = day_start(picked[0]), day_start(picked[1] + timedelta(days=1))
    return EventFilter(start_utc=start, end_utc=end, usernames=sel_users, source_ips=sel_ips,
                       event_types=sel_types, results=sel_results, severities=sel_sevs, text=text.strip() or None)


def flash():
    msg = st.session_state.pop("flash", None)
    if msg:
        st.success(msg)


# ---------------------------------------------------------------- sidebar
st.sidebar.title("🛡️ SentinelLite")
st.sidebar.caption("Offline security log analyzer and audit dashboard")
page = st.sidebar.radio("Navigate", PAGES, label_visibility="collapsed")
st.sidebar.divider()
if st.sidebar.button("Load demonstration dataset"):
    results = services.load_demo(db)
    st.session_state["flash"] = ("Demonstration data loaded (synthetic): "
                                 + ", ".join(f"{r.source_file}: {r.new_events} new events" for r in results))
    st.rerun()
st.sidebar.caption(f"Database: `{db.path}`\n\nLocal only. No network calls, no telemetry. All times UTC.")


# ---------------------------------------------------------------- pages
def page_overview():
    st.title("Overview")
    flash()
    with db.connect() as conn:
        stats = dbm.overview_stats(conn)
        lo, hi = dbm.time_span(conn)
        if stats["total_events"] == 0 and stats["rejected_records"] == 0:
            st.info("No data has been imported yet. Use **Import Logs**, or click **Load demonstration dataset** "
                    "in the sidebar to load clearly-labelled synthetic logs.")
            return
        c = st.columns(4)
        c[0].metric("Total events", stats["total_events"])
        c[1].metric("Failed authentication events", stats["failed_auth_events"])
        c[2].metric("Open alerts", stats["open_alerts"])
        c[3].metric("Rejected records", stats["rejected_records"])
        st.subheader("Alerts by severity")
        sc = st.columns(4)
        for col, sev in zip(sc, ["Critical", "High", "Medium", "Low"]):
            col.metric(sev_label(sev), stats["alerts_by_severity"][sev])
        st.subheader("Events over time (UTC)")
        span_days = (date.fromisoformat(hi[:10]) - date.fromisoformat(lo[:10])).days if lo else 0
        bucket = "hour" if span_days <= 3 else "day"
        series = dbm.events_over_time(conn, None, bucket)
        df = pd.DataFrame(series, columns=["time", "events"]).set_index("time")
        st.bar_chart(df)
        st.caption(f"Grouped by {bucket}. Source: events stored in the local database.")
        st.subheader("Recent alerts")
        alerts = dbm.query_alerts(conn, None, limit=10)
    if alerts:
        st.dataframe(to_df([{**a, "severity": sev_label(a["severity"])} for a in alerts],
                           ["alert_id", "rule_id", "severity", "status", "username", "source_ip", "detected_at_utc"]),
                     hide_index=True)
    else:
        st.write("No alerts yet.")


def page_import():
    st.title("Import Logs")
    flash()
    st.caption("Supported: .log/.txt (Linux auth log), .csv, .json. Files are parsed as untrusted data and never executed. "
               f"Limit {config.MAX_UPLOAD_MB} MB per file.")
    c1, c2 = st.columns(2)
    tz_text = c1.text_input("Time zone for timestamps WITHOUT an offset", value=config.DEFAULT_ASSUMED_TZ,
                            help="UTC or an offset such as +05:30. Timestamps that carry their own offset are always honoured.")
    year = c2.number_input("Year for classic syslog lines (no year in the log)", min_value=1990, max_value=2100,
                           value=datetime.now(timezone.utc).year, step=1)
    files = st.file_uploader("Choose log files", type=[e.lstrip(".") for e in config.SUPPORTED_EXTENSIONS],
                             accept_multiple_files=True)
    if not files:
        st.info("Choose one or more files to see a validation preview before anything is stored.")
        return
    previews = []
    for f in files:
        data = f.getvalue()
        pr, events, rejects = services.preview_file(f.name, data, tz_text, int(year))
        previews.append((f.name, data))
        with st.expander(f"{pr.source_file}  -  format: {pr.fmt}", expanded=True):
            if pr.fatal_error:
                st.error(f"Cannot import this file: {pr.fatal_error}")
                continue
            m = st.columns(4)
            m[0].metric("Total records", pr.total)
            m[1].metric("Parsed OK", len(pr.accepted))
            m[2].metric("Rejected", len(pr.rejected))
            m[3].metric("Blank/comment lines skipped", pr.skipped_lines)
            t1, t2 = st.tabs([f"Accepted preview ({len(events)})", f"Rejected ({len(rejects)})"])
            with t1:
                st.dataframe(to_df(events[:200], ["source_line", "timestamp_utc", "username", "source_ip", "event_type",
                                                  "result", "severity"]), hide_index=True)
                if len(events) > 200:
                    st.caption("Showing the first 200 events.")
            with t2:
                if rejects:
                    st.warning("Rejected records are kept (not discarded) and will raise rule LOG-001.")
                    st.dataframe(to_df(rejects, ["source_line", "reason", "original_record"]), hide_index=True)
                else:
                    st.write("No rejected records.")
    if st.button("Import validated file(s) into the local database", type="primary"):
        out = []
        for name, data in previews:
            try:
                s = services.import_file(db, name, data, tz_text, int(year))
                out.append(s)
            except Exception as exc:  # show a clear message instead of a stack trace
                st.error(f"Import of {name} failed and was rolled back: {exc}")
        for s in out:
            if s.error:
                st.error(f"{s.source_file}: {s.error}")
            else:
                st.success(f"{s.source_file}: {s.parsed_records} parsed, {s.rejected_records} rejected of {s.total_records}. "
                           f"New events {s.new_events}, duplicates skipped {s.duplicate_events}. "
                           f"New alerts: {s.new_alerts}.")


def page_events():
    st.title("Event Explorer")
    with db.connect() as conn:
        if dbm.count_events(conn) == 0:
            st.info("No events stored yet. Import logs or load the demonstration dataset.")
            return
    f = event_filter_ui("ev")
    with db.connect() as conn:
        total = dbm.count_events(conn, f)
        rows = dbm.query_events(conn, f, limit=1000)
    st.write(f"**{total}** matching events" + (" (showing the newest 1000)" if total > 1000 else ""))
    cols = ["timestamp_utc", "username", "source_ip", "event_type", "result", "severity", "source_file", "source_line", "event_id"]
    st.dataframe(to_df(rows, cols), hide_index=True)
    if rows:
        st.subheader("Event details")
        lookup = {r["event_id"]: r for r in rows}
        choice = st.selectbox("Select an event", list(lookup), format_func=lambda i: (
            f"{lookup[i]['timestamp_utc']} | {lookup[i]['username'] or UNAVAILABLE_LABEL} | "
            f"{lookup[i]['source_ip'] or UNAVAILABLE_LABEL} | {lookup[i]['event_type']}"))
        ev = lookup[choice]
        d1, d2 = st.columns(2)
        d1.write(f"**Event ID:** `{ev['event_id']}`")
        d1.write(f"**Timestamp (UTC):** {ev['timestamp_utc']}")
        d1.write(f"**Username:** {ev['username'] or UNAVAILABLE_LABEL}")
        d1.write(f"**Source IP:** {ev['source_ip'] or UNAVAILABLE_LABEL}")
        d2.write(f"**Type / result / severity:** {ev['event_type']} / {ev['result']} / {ev['severity']}")
        d2.write(f"**Source file:** {ev['source_file']}  (line/record {ev['source_line']})")
        d2.write(f"**Ingested (UTC):** {ev['ingestion_time_utc']}")
        st.write("**Original record (exactly as imported):**")
        st.code(ev["original_message"], language=None)
        with db.connect() as conn:
            related = dbm.alerts_for_event(conn, ev["event_id"])
        if related:
            st.write("**Referenced by alerts:** " + ", ".join(f"`{a['alert_id']}` ({a['rule_id']})" for a in related))


def page_alerts():
    st.title("Security Alerts")
    flash()
    st.caption("Alerts are rule-based indicators that require investigation. They are not confirmed attacks.")
    with db.connect() as conn:
        rule_ids = [r[0] for r in conn.execute("SELECT DISTINCT rule_id FROM alerts ORDER BY rule_id")]
    c1, c2, c3 = st.columns(3)
    sevs = c1.multiselect("Severity", list(reversed(config.SEVERITY_ORDER)), key="al_s")
    stats = c2.multiselect("Status", config.ALERT_STATUSES, key="al_st")
    rules_sel = c3.multiselect("Rule", rule_ids, key="al_r")
    with db.connect() as conn:
        alerts = dbm.query_alerts(conn, AlertFilter(severities=sevs, statuses=stats, rule_ids=rules_sel))
    if not alerts:
        st.info("No alerts match. Import data (or load the demonstration dataset) to generate alerts.")
    else:
        st.dataframe(to_df([{**a, "severity": sev_label(a["severity"])} for a in alerts],
                           ["alert_id", "rule_id", "rule_name", "severity", "status", "username", "source_ip", "detected_at_utc"]),
                     hide_index=True)
        lookup = {a["alert_id"]: a for a in alerts}
        choice = st.selectbox("Select an alert", list(lookup),
                              format_func=lambda i: f"{i} | {lookup[i]['rule_id']} | {lookup[i]['severity']} | {lookup[i]['status']}")
        a = lookup[choice]
        st.subheader(f"{a['rule_id']} - {a['rule_name']}")
        m = st.columns(4)
        m[0].metric("Severity", a["severity"])
        m[1].metric("Status", a["status"])
        m[2].metric("Username", a["username"] or UNAVAILABLE_LABEL)
        m[3].metric("Source IP", a["source_ip"] or UNAVAILABLE_LABEL)
        st.write(f"**Why it triggered:** {a['explanation']}")
        st.write(f"**Detected (UTC):** {a['detected_at_utc']}" +
                 (f"   |   **Window:** {a['window_start_utc']} to {a['window_end_utc']}" if a["window_start_utc"] else ""))
        with db.connect() as conn:
            if a["rule_id"] == "LOG-001":
                refs = dbm.get_rejects_by_ids(conn, a["supporting_event_ids"])
                st.write(f"**Supporting rejected records ({len(refs)}):**")
                st.dataframe(to_df(refs, ["reject_id", "source_file", "source_line", "reason", "original_record"]), hide_index=True)
            else:
                refs = dbm.get_events_by_ids(conn, a["supporting_event_ids"])
                st.write(f"**Supporting events ({len(refs)}):**")
                st.dataframe(to_df(refs, ["event_id", "timestamp_utc", "username", "source_ip", "event_type", "result",
                                          "source_file", "source_line"]), hide_index=True)
        if a["status"] == "Open":
            if st.button("Mark as reviewed (writes an audit record)", key=f"rev_{a['alert_id']}"):
                if services.review_alert(db, a["alert_id"]):
                    st.session_state["flash"] = f"Alert {a['alert_id']} marked as Reviewed and recorded in the audit trail."
                st.rerun()
        else:
            st.success(f"Reviewed at {a['reviewed_at_utc']} UTC")

    with st.expander("Rule parameters (re-run detection with different thresholds)"):
        d = config.DEFAULT_RULES
        p1, p2 = st.columns(2)
        a1t = p1.number_input("AUTH-001 failed attempts", 1, 1000, d["AUTH-001"]["threshold"])
        a1w = p2.number_input("AUTH-001 window (seconds)", 1, 86400, d["AUTH-001"]["window_seconds"])
        a2t = p1.number_input("AUTH-002 failed attempts before success", 1, 1000, d["AUTH-002"]["failed_threshold"])
        a2w = p2.number_input("AUTH-002 window (seconds)", 1, 86400, d["AUTH-002"]["window_seconds"])
        s1t = p1.number_input("SYS-001 error events", 1, 10000, d["SYS-001"]["threshold"])
        s1w = p2.number_input("SYS-001 window (seconds)", 1, 86400, d["SYS-001"]["window_seconds"])
        st.caption("Adds only alerts that are not already stored. Existing alerts are never deleted or rewritten.")
        if st.button("Run detection now"):
            new = services.run_detection(db, {
                "AUTH-001": {"threshold": int(a1t), "window_seconds": int(a1w)},
                "AUTH-002": {"failed_threshold": int(a2t), "window_seconds": int(a2w)},
                "SYS-001": {"threshold": int(s1t), "window_seconds": int(s1w)}})
            st.session_state["flash"] = f"Detection finished: {len(new)} new alert(s)."
            st.rerun()


def page_audit():
    st.title("Audit Integrity")
    st.caption("Every import, alert creation, review and backup appends a record to a SHA-256 hash chain.")
    with db.connect() as conn:
        records = audit.list_audit_records(conn, newest_first=True)
        checkpoint = audit.get_checkpoint(conn)
    if not records:
        st.info("The audit trail is empty. It fills as you import data and review alerts.")
        return
    if st.button("Verify audit chain", type="primary"):
        with db.connect() as conn:
            res = audit.verify_chain(conn)
        if res.valid:
            st.success(f"Chain VALID: {res.records_checked} records checked. {res.reason}.")
        else:
            st.error(f"Chain INVALID. First inconsistency at audit_id {res.first_invalid_id}: {res.reason}.")
        st.code(f"head_hash = {res.head_hash}", language=None)
    st.subheader("Audit records (newest first)")
    st.dataframe(to_df(records[:200], ["audit_id", "timestamp_utc", "action", "record_id", "actor", "previous_hash", "record_hash"]),
                 hide_index=True)
    st.caption("Each record_hash = SHA-256 of the canonical JSON of (audit_id, timestamp, action, record_id, actor, previous_hash).")

    st.subheader("External checkpoint")
    st.write("A checkpoint is the latest record id and hash. **Store it somewhere the database owner cannot silently change** "
             "(printed, on a separate machine, with a second administrator). It lets you detect truncation and full rewrites.")
    st.download_button("Download checkpoint (JSON)", json.dumps(checkpoint, indent=2), file_name="sentinellite_checkpoint.json",
                       mime="application/json")
    up = st.file_uploader("Verify against a saved checkpoint", type=["json"], key="cp_upload")
    if up is not None:
        try:
            cp = json.loads(up.getvalue().decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            st.error("That file is not valid JSON.")
        else:
            with db.connect() as conn:
                res = audit.verify_against_checkpoint(conn, cp)
            (st.success if res.valid else st.error)(res.reason + (f" (record {res.first_invalid_id})" if res.first_invalid_id else ""))

    st.subheader("Tamper-detection demonstration (works on temporary copies; your data is untouched)")
    if st.button("Run tamper demonstration"):
        out = services.tamper_demo(db)
        if out is None:
            st.warning("Need at least 3 audit records. Import some data first.")
        else:
            rows = [{"Scenario": r["scenario"],
                     "Chain check alone": "valid" if r["chain_check"].valid else f"INVALID at id {r['chain_check'].first_invalid_id}",
                     "Chain + checkpoint": "valid" if r["checkpoint_check"].valid else f"INVALID at id {r['checkpoint_check'].first_invalid_id}"}
                    for r in out]
            st.dataframe(pd.DataFrame(rows), hide_index=True)
            st.info("Truncating the newest record leaves a valid chain; only the external checkpoint reveals it. "
                    "That is why checkpoints must be stored separately.")
    with st.expander("Security limitations (read before relying on this)"):
        st.markdown(
            "- A hash chain makes tampering **evident**; it does not **prevent** it.\n"
            "- Someone who can rewrite the whole database can recompute a fully valid chain.\n"
            "- SQLite triggers that block UPDATE/DELETE are a safety net against bugs, not a security boundary.\n"
            "- This is not an immutable store and not forensically certified evidence.")


def page_reports():
    st.title("Reports")
    with db.connect() as conn:
        if dbm.count_events(conn) == 0 and not dbm.query_alerts(conn, None, 1):
            st.info("Nothing to report yet. Import logs or load the demonstration dataset.")
            return
    st.subheader("Event filters")
    ef = event_filter_ui("rp")
    st.subheader("Alert filters")
    c1, c2 = st.columns(2)
    sevs = c1.multiselect("Severity", list(reversed(config.SEVERITY_ORDER)), key="rp_as")
    stats = c2.multiselect("Status", config.ALERT_STATUSES, key="rp_ast")
    af = AlertFilter(severities=sevs, statuses=stats)
    with db.connect() as conn:
        total = dbm.count_events(conn, ef)
        events = dbm.query_events(conn, ef, limit=100_000)
        alerts = dbm.query_alerts(conn, af, limit=None)
        records = audit.list_audit_records(conn)
        verification = audit.verify_chain(conn).to_dict()
        rejected = dbm.overview_stats(conn)["rejected_records"]
    st.write(f"**{total}** events and **{len(alerts)}** alerts match the filters.")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    d1, d2, d3 = st.columns(3)
    d1.download_button("Events CSV", rep.events_to_csv(events), file_name=f"events_{stamp}.csv", mime="text/csv")
    d2.download_button("Alerts CSV", rep.alerts_to_csv(alerts), file_name=f"alerts_{stamp}.csv", mime="text/csv")
    report = rep.generate_audit_report(events=events[:5000], total_matching_events=total, alerts=alerts,
                                       event_filters=ef.describe(), alert_filters=af.describe(),
                                       audit_result=verification, audit_record_count=len(records), rejected_count=rejected)
    d3.download_button("Audit report (Markdown)", report, file_name=f"audit_report_{stamp}.md", mime="text/markdown")
    with st.expander("Preview audit report"):
        st.text(report)
    st.subheader("Database backup")
    st.caption("Creates a consistent copy next to the database (data/backups/). Copy it to removable media for safekeeping.")
    if st.button("Create database backup"):
        dest = services.backup_database(db)
        st.success(f"Backup written to {dest}")


{"Overview": page_overview, "Import Logs": page_import, "Event Explorer": page_events,
 "Security Alerts": page_alerts, "Audit Integrity": page_audit, "Reports": page_reports}[page]()
