"""Parsers for the supported log formats.

Imported content is UNTRUSTED DATA. Nothing here evaluates, executes or
interprets log text as instructions: we only apply regular expressions and
standard-library parsers (csv, json, ipaddress, datetime).

Supported formats
-----------------
1. Linux auth log (.log / .txt). Two line prefixes are understood:
     rsyslog/ISO : 2026-03-14T10:15:00.000000+00:00 host sshd[812]: Failed password for admin from 203.0.113.45 port 4022 ssh2
     classic     : Mar 14 10:15:00 host sshd[812]: Failed password for admin from 203.0.113.45 port 4022 ssh2
   Classic syslog has NO year and NO time zone, so both are supplied explicitly
   by the caller (assumed_tz, syslog_year). Lines starting with '#' are
   comments and are counted in ParseResult.skipped_lines.
2. CSV (.csv): header row with columns
     timestamp (required), username, source_ip, event_type, result, message
3. JSON (.json): a JSON array of objects, an object with an "events" (or
   "records") array, or JSON Lines. Object keys are the same as the CSV columns.

Every record is returned (accepted or rejected with a reason); none are dropped.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import config

csv.field_size_limit(1_000_000)

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_TZ_RE = re.compile(r"^(?:UTC|GMT)?\s*(?P<sign>[+-])\s*(?P<h>\d{1,2})(?::?(?P<m>\d{2}))?$", re.I)
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

_LINE_RE = re.compile(
    r"^(?P<ts>"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r")\s+(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_CLASSIC_TS_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})$")
_FAILED_RE = re.compile(r"Failed (?P<method>[\w-]+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_ACCEPTED_RE = re.compile(r"Accepted (?P<method>[\w-]+) for (?P<user>\S+) from (?P<ip>\S+)")
_ERROR_RE = re.compile(r"\b(?:error|fatal|segfault|panic)\b", re.I)


@dataclass
class ParsedRecord:
    """One input record, parsed or rejected. Original text is always kept."""
    source_file: str
    source_line: int           # physical line number (auth log/CSV/JSONL) or record number (JSON array)
    original: str
    fields: dict | None = None  # timestamp (aware UTC datetime), username, source_ip, event_type, result, message
    error: str | None = None    # set when rejected


@dataclass
class ParseResult:
    source_file: str
    fmt: str
    records: list[ParsedRecord] = field(default_factory=list)
    skipped_lines: int = 0      # blank lines and '#' comments (auth log only for comments)
    fatal_error: str | None = None

    @property
    def accepted(self) -> list[ParsedRecord]:
        return [r for r in self.records if r.error is None]

    @property
    def rejected(self) -> list[ParsedRecord]:
        return [r for r in self.records if r.error is not None]

    @property
    def total(self) -> int:
        return len(self.records)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def clean_text(value, limit: int = config.MAX_FIELD_CHARS) -> str:
    """Strip control characters (log-injection hygiene) and cap length."""
    text = _CONTROL_RE.sub(" ", str(value)).strip()
    return text[:limit]


def _original(text: str) -> str:
    if len(text) > config.MAX_ORIGINAL_CHARS:
        return text[: config.MAX_ORIGINAL_CHARS] + " ...[truncated by SentinelLite]"
    return text


def parse_tz_offset(value: str) -> timezone:
    """'UTC', 'Z', '+05:30', '-0800', '+5' -> datetime.timezone. Raises ValueError."""
    v = (value or "").strip()
    if v.upper() in ("", "UTC", "GMT", "Z"):
        return timezone.utc
    m = _TZ_RE.match(v)
    if not m:
        raise ValueError(f"Unrecognised time-zone offset '{value}'. Use UTC or e.g. +05:30")
    hours, minutes = int(m.group("h")), int(m.group("m") or 0)
    if hours > 14 or minutes > 59:
        raise ValueError(f"Time-zone offset '{value}' is out of range")
    delta = timedelta(hours=hours, minutes=minutes)
    return timezone(delta if m.group("sign") == "+" else -delta)


def parse_timestamp(value, assumed_tz: timezone = timezone.utc) -> datetime:
    """Parse a timestamp into an aware UTC datetime.

    * Offsets / 'Z' in the text are honoured.
    * Naive timestamps are interpreted in ``assumed_tz`` (explicit, documented).
    * Numbers are Unix epoch seconds (UTC).
    """
    try:
        if isinstance(value, bool):
            raise ValueError("boolean is not a timestamp")
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(value, tz=timezone.utc)
        else:
            text = str(value).strip()
            if not text:
                raise ValueError("empty timestamp")
            if re.fullmatch(r"\d{9,11}(?:\.\d+)?", text):
                dt = datetime.fromtimestamp(float(text), tz=timezone.utc)
            else:
                dt = datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=assumed_tz)
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError(f"invalid timestamp {clean_text(value, 60)!r}") from exc
    dt = dt.astimezone(timezone.utc)
    if not 1990 <= dt.year <= 2100:
        raise ValueError(f"timestamp {clean_text(value, 60)!r} is outside the supported range (1990-2100)")
    return dt


def validate_ip(value: str) -> str:
    """Return the normalised IP string or raise ValueError."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise ValueError(f"invalid IP address {clean_text(value, 60)!r}") from None


def _physical_lines(text: str) -> list[str]:
    """Split on \\n, \\r or \\r\\n only, so line numbers match what editors show."""
    return list(io.StringIO(text, newline=""))


def _classic_timestamp(ts: str, year: int, tz: timezone) -> datetime:
    m = _CLASSIC_TS_RE.match(ts)
    if not m or m.group("mon") not in _MONTHS:
        raise ValueError(f"invalid timestamp {ts!r}")
    hh, mm, ss = (int(x) for x in m.group("time").split(":"))
    try:
        dt = datetime(year, _MONTHS[m.group("mon")], int(m.group("day")), hh, mm, ss, tzinfo=tz)
    except ValueError:
        raise ValueError(f"invalid timestamp {ts!r}") from None
    return dt.astimezone(timezone.utc)


# --------------------------------------------------------------------------
# Format 1: Linux auth log
# --------------------------------------------------------------------------
def parse_auth_log(text: str, source_file: str, assumed_tz: timezone = timezone.utc,
                   syslog_year: int | None = None) -> ParseResult:
    result = ParseResult(source_file=source_file, fmt="auth_log")
    year = syslog_year or datetime.now(timezone.utc).year
    for lineno, raw in enumerate(_physical_lines(text), start=1):
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            result.skipped_lines += 1
            continue
        original = _original(line)
        m = _LINE_RE.match(stripped)
        if not m:
            result.records.append(ParsedRecord(source_file, lineno, original,
                                               error="line does not match a supported auth-log format"))
            continue
        try:
            ts_text = m.group("ts")
            if _CLASSIC_TS_RE.match(ts_text):
                ts = _classic_timestamp(ts_text, year, assumed_tz)
            else:
                ts = parse_timestamp(ts_text, assumed_tz)
            msg = m.group("msg")
            username = ip = None
            event_type, res = "other", "unknown"
            fm = _FAILED_RE.search(msg)
            am = _ACCEPTED_RE.search(msg)
            if fm or am:
                hit = fm or am
                username = clean_text(hit.group("user"))
                ip = validate_ip(hit.group("ip"))
                event_type, res = ("login_failure", "failure") if fm else ("login_success", "success")
            elif _ERROR_RE.search(msg):
                event_type, res = "system_error", "error"
            fields = {"timestamp": ts, "username": username, "source_ip": ip,
                      "event_type": event_type, "result": res, "message": clean_text(msg, 512)}
            result.records.append(ParsedRecord(source_file, lineno, original, fields=fields))
        except ValueError as exc:
            result.records.append(ParsedRecord(source_file, lineno, original, error=str(exc)))
        if len(result.records) > config.MAX_RECORDS_PER_FILE:
            result.fatal_error = f"file exceeds {config.MAX_RECORDS_PER_FILE} records; split it and import in parts"
            return result
    return result


# --------------------------------------------------------------------------
# Shared builder for the structured formats (CSV / JSON)
# --------------------------------------------------------------------------
def _structured_record(mapping: dict, source_file: str, number: int, original: str,
                       assumed_tz: timezone) -> ParsedRecord:
    original = _original(original)
    try:
        ts_raw = mapping.get("timestamp")
        if ts_raw is None or (isinstance(ts_raw, str) and not ts_raw.strip()):
            raise ValueError("missing required field 'timestamp'")
        ts = parse_timestamp(ts_raw, assumed_tz)
        out: dict = {"timestamp": ts}
        for key in ("username", "source_ip", "event_type", "result", "message"):
            v = mapping.get(key)
            if v is None or (isinstance(v, str) and not v.strip()):
                out[key] = None
                continue
            if isinstance(v, bool) or not isinstance(v, (str, int, float)):
                raise ValueError(f"field '{key}' must be a string or number")
            out[key] = clean_text(v, 512 if key == "message" else config.MAX_FIELD_CHARS)
        if out["source_ip"] is not None:
            out["source_ip"] = validate_ip(out["source_ip"])
        return ParsedRecord(source_file, number, original, fields=out)
    except ValueError as exc:
        return ParsedRecord(source_file, number, original, error=str(exc))


# --------------------------------------------------------------------------
# Format 2: CSV
# --------------------------------------------------------------------------
def parse_csv(text: str, source_file: str, assumed_tz: timezone = timezone.utc) -> ParseResult:
    result = ParseResult(source_file=source_file, fmt="csv")
    lines = _physical_lines(text)
    reader = csv.reader(lines)
    header: list[str] | None = None
    prev_line_num = 0
    while True:
        try:
            row = next(reader)
        except StopIteration:
            break
        except csv.Error as exc:
            raw = "".join(lines[prev_line_num:reader.line_num]).rstrip("\r\n")
            prev_line_num = reader.line_num
            if header is not None:
                result.records.append(ParsedRecord(source_file, reader.line_num, _original(raw),
                                                   error=f"CSV syntax error: {exc}"))
            continue
        raw = "".join(lines[prev_line_num:reader.line_num]).rstrip("\r\n")
        start_line = prev_line_num + 1
        prev_line_num = reader.line_num
        if not row or all(not c.strip() for c in row):
            result.skipped_lines += 1
            continue
        if header is None:
            header = [h.strip().lower() for h in row]
            if "timestamp" not in header:
                result.fatal_error = "CSV header must contain a 'timestamp' column"
                return result
            continue
        if len(row) != len(header):
            result.records.append(ParsedRecord(
                source_file, start_line, _original(raw),
                error=f"expected {len(header)} fields but found {len(row)}"))
        else:
            result.records.append(_structured_record(dict(zip(header, row)), source_file,
                                                     start_line, raw, assumed_tz))
        if len(result.records) > config.MAX_RECORDS_PER_FILE:
            result.fatal_error = f"file exceeds {config.MAX_RECORDS_PER_FILE} records; split it and import in parts"
            return result
    if header is None:
        result.fatal_error = "CSV file has no header row"
    return result


# --------------------------------------------------------------------------
# Format 3: JSON / JSON Lines
# --------------------------------------------------------------------------
def parse_json(text: str, source_file: str, assumed_tz: timezone = timezone.utc) -> ParseResult:
    result = ParseResult(source_file=source_file, fmt="json")
    try:
        doc = json.loads(text)
    except RecursionError:
        result.fatal_error = "JSON is nested too deeply"
        return result
    except ValueError:
        doc = None  # not a single JSON document; try JSON Lines below

    if doc is not None:
        if isinstance(doc, dict):
            for key in ("events", "records"):
                if isinstance(doc.get(key), list):
                    doc = doc[key]
                    break
            else:
                doc = [doc]
        if not isinstance(doc, list):
            result.fatal_error = "JSON must be an array of objects, an object with an 'events' array, or JSON Lines"
            return result
        if len(doc) > config.MAX_RECORDS_PER_FILE:
            result.fatal_error = f"file exceeds {config.MAX_RECORDS_PER_FILE} records; split it and import in parts"
            return result
        for number, item in enumerate(doc, start=1):
            original = json.dumps(item, ensure_ascii=False, sort_keys=True, default=str)
            if not isinstance(item, dict):
                result.records.append(ParsedRecord(source_file, number, _original(original),
                                                   error="record is not a JSON object"))
            else:
                result.records.append(_structured_record(item, source_file, number, original, assumed_tz))
        return result

    # JSON Lines
    for lineno, raw in enumerate(_physical_lines(text), start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            result.skipped_lines += 1
            continue
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            result.records.append(ParsedRecord(source_file, lineno, _original(line),
                                               error="line is not valid JSON"))
            continue
        if not isinstance(item, dict):
            result.records.append(ParsedRecord(source_file, lineno, _original(line),
                                               error="record is not a JSON object"))
        else:
            result.records.append(_structured_record(item, source_file, lineno, line, assumed_tz))
        if len(result.records) > config.MAX_RECORDS_PER_FILE:
            result.fatal_error = f"file exceeds {config.MAX_RECORDS_PER_FILE} records; split it and import in parts"
            return result
    if not result.records and not result.fatal_error:
        result.fatal_error = "file is not valid JSON or JSON Lines"
    return result


# --------------------------------------------------------------------------
# Dispatcher
# --------------------------------------------------------------------------
def parse_file(filename: str, data: bytes, assumed_tz: timezone = timezone.utc,
               syslog_year: int | None = None) -> ParseResult:
    """Parse uploaded bytes by file extension. Never raises for bad content."""
    safe_name = clean_text(Path(str(filename)).name, 200) or "unnamed"
    ext = Path(safe_name).suffix.lower()
    if ext not in config.SUPPORTED_EXTENSIONS:
        return ParseResult(safe_name, "unsupported",
                           fatal_error=f"unsupported file type '{ext}'. Supported: {', '.join(config.SUPPORTED_EXTENSIONS)}")
    if len(data) > config.MAX_UPLOAD_MB * 1024 * 1024:
        return ParseResult(safe_name, "unsupported",
                           fatal_error=f"file is larger than the {config.MAX_UPLOAD_MB} MB limit")
    if not data.strip():
        return ParseResult(safe_name, "unsupported", fatal_error="file is empty")
    text = data.decode("utf-8-sig", errors="replace")
    if ext == ".csv":
        return parse_csv(text, safe_name, assumed_tz)
    if ext == ".json":
        return parse_json(text, safe_name, assumed_tz)
    return parse_auth_log(text, safe_name, assumed_tz, syslog_year)
