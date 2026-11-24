# SentinelLite - Offline Security Log Analyzer and Audit Dashboard

A local, single-machine tool that imports authentication/system logs, normalises them into one schema,
applies explainable detection rules, and records every action in a tamper-evident audit trail.
It needs **no internet, accounts, API keys or cloud services** after installation. All data stays in one
local SQLite file. All timestamps are handled in UTC.

> **Honest status.** The core engine (parsers, normaliser, database, rules, audit chain, exports, workflows) is covered by
> **127 automated pytest tests that were executed and pass** (Python 3.13.18, pandas 3.0.5, pytest 9.1.1, SQLite 3.53, Linux).
> **Not verified by the author:** the live Streamlit UI inside a real Streamlit install (Streamlit could not be installed in the
> build sandbox), the Windows `.bat` scripts, and Python 3.11/3.12. The UI page logic *was* exercised against a stand-in for the
> `streamlit` module (no exceptions on any page or button handler), which proves the application logic but not rendering.
> **Do the 2-minute smoke test below before your demo.**

## Quick start (Windows, no administrator rights)

Requires Python 3.11+ from python.org.

```bat
setup_windows.bat        :: one time: creates .venv and installs dependencies
run_tests_windows.bat    :: runs all tests  (equivalent: python -m pytest)
run_windows.bat          :: starts the app at http://127.0.0.1:8501
```

Manual equivalent:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m pytest
streamlit run app.py --server.address 127.0.0.1
```

### 2-minute smoke test (do this before presenting)
1. `run_tests_windows.bat` -> expect `127 passed`.
2. `run_windows.bat`, open http://127.0.0.1:8501 -> dark dashboard, empty state on Overview.
3. Click **Load demonstration dataset** (sidebar) -> Overview shows 30 events, 9 failed-auth events, 6 alerts, 4 rejected records.
4. **Audit Integrity** -> *Verify audit chain* -> VALID (9 records). Run the *tamper demonstration*.
5. If a page shows an error, note which one, and see Troubleshooting.

## Offline installation (authorised air-gapped environments)
On a **connected machine with the same OS, CPU architecture and Python minor version** as the target:
```bat
pip download -r requirements.txt -d wheels
```
Copy the project folder **including `wheels/`** to the target via approved media. Then run `setup_windows.bat`: when a
`wheels` folder exists it installs with `--no-index --find-links wheels` and never contacts the network. Follow your
organisation's media-transfer and software-approval procedures. For repeatable installs, run `pip freeze > requirements-lock.txt`
after a good install and download from that lock file instead.

## Architecture

```
app.py              Streamlit UI only (6 pages). Renders log text with st.dataframe/st.code, never as HTML.
services.py         Workflows: preview, import (one transaction), run detection, review alert, demo load, backup, tamper demo.
log_parser.py       Auth-log / CSV / JSON parsers. Untrusted input. Never drops a record.
normalizer.py       Common event schema, deterministic IDs, severity, type/result canonicalisation.
detection_rules.py  PURE functions: AUTH-001, AUTH-002, LOG-001, SYS-001 + duplicate suppression.
database.py         SQLite schema, parameterised queries, transactions, filters, backup.
audit_integrity.py  SHA-256 hash chain, verification, external checkpoints.
report_export.py    CSV export (formula-injection safe) + human-readable audit report.
config.py           Paths, limits, default rule parameters.
sample_logs/        Synthetic demonstration data (clearly labelled).
tests/              pytest suite (temporary databases only).
```
**Structural additions beyond the requested layout:** `services.py` (keeps the UI thin and the full workflow testable without
Streamlit), `tests/helpers.py`, `pytest.ini`, `.streamlit/config.toml` (dark theme, 127.0.0.1, telemetry off), and the `.bat` scripts.

Data flow: `file bytes -> parse (accepted | rejected+reason) -> normalise -> one DB transaction (batch + events + rejects + audit record) -> detection over all stored data -> alerts (+ audit records)`.

## Supported log formats

**1. Linux auth log** (`.log`, `.txt`). Two prefixes are accepted:
```
2026-03-14T10:15:00.000000+00:00 host sshd[812]: Failed password for admin from 203.0.113.45 port 4022 ssh2   (rsyslog/ISO, has offset)
Mar 14 10:15:00 host sshd[812]: Accepted publickey for alice from 198.51.100.10 port 22 ssh2                  (classic: NO year, NO zone)
```
Classic syslog lacks a year and time zone, so the Import page asks for both explicitly. Lines starting with `#` and blank lines are
counted as "skipped" in the statistics. Recognised: `Failed <method> for [invalid user] <u> from <ip>`, `Accepted <method> for <u> from <ip>`,
lines containing `error`/`fatal`/`segfault`/`panic` (system errors). Other well-formed lines are stored as event type `other`.

**2. CSV** (`.csv`): header row required, column names case-insensitive:
`timestamp` (required), `username`, `source_ip`, `event_type`, `result`, `message`.

**3. JSON** (`.json`): array of objects, or `{"events": [...]}` / `{"records": [...]}`, or JSON Lines. Same keys as CSV.
`timestamp` may be ISO 8601 (with `Z`/offset), a naive `YYYY-MM-DD HH:MM:SS` (interpreted in the time zone chosen on the Import page, default UTC), or Unix epoch seconds.

## Common event schema
`event_id, timestamp_utc, source_file, source_line, username, source_ip, event_type, result, severity, original_message, ingestion_time_utc`

* Missing username/IP are stored as NULL and shown as `(unavailable)`. Nothing is invented. A record without a usable timestamp is rejected, never guessed.
* `event_type`/`result` are `unknown` when absent; `result` is derived only when an explicit event type implies it (e.g. `login_failure` -> `failure`).
* Malformed/unsupported records go to `rejected_records` with a reason and the original text; they raise **LOG-001**.
* **Deduplication policy:** `event_id = "EVT-" + SHA-256(source_file, source_line, original_record)[:24]`. Re-importing the same file adds no events
  (they are counted as "duplicates skipped") and creates a new import-batch row so the attempt remains auditable. *Limitation:* identical content under a different filename counts as new data.

## Detection rules (all thresholds configurable on the Security Alerts page)
| Rule | Default | Meaning |
|---|---|---|
| AUTH-001 | >= 5 failures, same username + IP, within 120 s (inclusive) | Repeated failed authentication |
| AUTH-002 | success preceded by >= 3 failures (since the last success), same username + IP, within 600 s | Success after repeated failures |
| LOG-001 | any rejected record | One alert per source file, referencing rejected-record IDs |
| SYS-001 | >= 5 error events (any user/IP) within 300 s | Elevated error rate |

Alerts hold: ID, rule, severity, detection time, username/IP (if any), an explanation, supporting event IDs, and status (Open/Reviewed).
They are worded as **indicators requiring investigation, not confirmed attacks**. Comparisons use UTC datetimes after sorting by (time, id), so import order,
midnight and mixed source time zones do not change results. Events lacking a username or IP cannot be attributed, so AUTH rules skip them.
*Duplicate prevention:* deterministic `dedup_key` plus overlap suppression for window rules, so re-running detection or importing late events that extend an
existing burst does not create a second alert. *Limitation:* an existing alert's supporting list is not rewritten if a window later grows.

## Audit trail and its limits
Actions recorded: `IMPORT_BATCH`, `ALERT_CREATED`, `ALERT_REVIEWED`, `DATABASE_BACKUP`. Each record stores `audit_id, timestamp_utc, action, record_id, actor, previous_hash, record_hash`,
where `record_hash = SHA-256(canonical JSON of all other fields)`. `verify_chain()` returns the **first invalid audit_id** and the reason (modified record, missing record, or broken link).

**What it does not do.** A hash chain is tamper-*evident*, not tamper-*proof*. Anyone who can rewrite the whole database can recompute a fully valid chain, and deleting the
newest records leaves a valid shorter chain. The Audit page demonstrates both. Mitigation: download a **checkpoint** (latest id + hash) and keep it where the database owner cannot
silently alter it (second administrator, separate machine, printed and signed, write-once media), then *verify against checkpoint*. SQLite triggers blocking UPDATE/DELETE on the
audit table are a safety net against application bugs, **not** a security boundary. This is **not** an immutable store and **not** forensically certified evidence.

## Security and operations
* Binds to `127.0.0.1` (config and launch flags). Do not change it to `0.0.0.0`. No telemetry, no outbound calls, no auto-upload, no external reporting.
* Imported content is data: parsed with regex/csv/json only, control characters stripped from fields, original text shown via `st.code`, never as HTML. SQL is fully parameterised (tested with injection strings). CSV exports neutralise spreadsheet formulas (`= + - @`).
* Limits: 10 MB per file, 100,000 records per file, original text capped at 8192 characters (marked when truncated). Uploaded filenames are reduced to their base name.
* **Access control:** the app has **no login**; anyone who can open the local port or read the database file has full access. Rely on OS accounts, disk encryption (e.g. BitLocker), and file permissions on `data/`. Use a dedicated standard (non-admin) Windows account.
* **Backup:** Reports page -> *Create database backup* (SQLite online-backup API, written to `data/backups/`, audited), or stop the app and copy `data/sentinellite.db`. Change the database location with the `SENTINELLITE_DB` environment variable.

## Known limitations
* Classic syslog has no year; a log spanning New Year needs splitting or the correct year selected. Timestamps are stored to the microsecond; sub-microsecond digits are dropped.
* The UI has not been verified in a real Streamlit install by the author (see status). Dependency versions are ranges, not a verified lock.
* AUTH rules need both username and IP; failures without them are stored but not correlated.
* Single-user, single-machine design. Detection re-scans all stored events on each run (fine for the 100k-record scale, not for very large archives).

## Troubleshooting
* `pip` cannot reach the internet -> use the offline procedure above.
* `streamlit` not found -> run via the venv (`run_windows.bat`) or `python -m streamlit run app.py`.
* Port busy -> add `--server.port 8502`.
* "database is locked" -> close other copies of the app; only one writer at a time.
* Start clean -> stop the app and delete `data/sentinellite.db` (this discards all stored data and the audit trail).

## Documents
`DEMO_SCRIPT.md` (5-minute demonstration) and `INTERVIEW_QA.md` (ten technical questions with implementation-grounded answers).
