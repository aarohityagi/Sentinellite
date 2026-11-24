"""Tamper-evident, append-only audit trail built as a SHA-256 hash chain.

Each audit record stores:
  audit_id, timestamp_utc, action, record_id, actor, previous_hash, record_hash

record_hash = SHA-256( canonical_json(audit_id, timestamp_utc, action,
                                      record_id, actor, previous_hash) )

The first record's previous_hash is GENESIS_HASH (64 zeros). Changing any field
of any record, deleting a record from the middle, or re-ordering records breaks
a link, and verify_chain() reports the FIRST invalid audit_id.

WHAT THIS DOES NOT PROVE (be precise in interviews)
---------------------------------------------------
* A hash chain is tamper-EVIDENT, not tamper-PROOF. Anyone who can rewrite the
  whole database can recompute every hash and produce a perfectly valid chain.
* Deleting the most recent records leaves a shorter but still valid chain.
* Defence: record a "checkpoint" (head id + head hash) somewhere the database
  owner cannot silently change it (printed/signed, write-once media, a separate
  machine, a second administrator). verify_against_checkpoint() detects
  truncation and full rewrites relative to that checkpoint.
* Neither SQLite nor this chain makes the data "immutable" or "forensically certified".
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

import config
from normalizer import fmt_utc

GENESIS_HASH = "0" * 64
CHECKPOINT_FORMAT = "sentinellite-checkpoint-v1"


def canonical_bytes(audit_id: int, timestamp_utc: str, action: str, record_id: str | None,
                    actor: str, previous_hash: str) -> bytes:
    """Deterministic serialisation: sorted keys, no whitespace, ASCII-escaped UTF-8."""
    payload = {
        "action": action,
        "actor": actor,
        "audit_id": audit_id,
        "previous_hash": previous_hash,
        "record_id": record_id,
        "timestamp_utc": timestamp_utc,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def compute_hash(audit_id: int, timestamp_utc: str, action: str, record_id: str | None,
                 actor: str, previous_hash: str) -> str:
    return hashlib.sha256(canonical_bytes(audit_id, timestamp_utc, action, record_id, actor, previous_hash)).hexdigest()


def append_audit(conn, action: str, record_id: str | None = None, actor: str = config.APP_ACTOR,
                 timestamp: datetime | None = None) -> dict:
    """Append one record. Call inside Database.transaction() so the id/hash
    read-modify-write is atomic with the change being audited."""
    last = conn.execute("SELECT audit_id, record_hash FROM audit_records ORDER BY audit_id DESC LIMIT 1").fetchone()
    audit_id = 1 if last is None else last["audit_id"] + 1
    previous = GENESIS_HASH if last is None else last["record_hash"]
    ts = fmt_utc(timestamp or datetime.now(timezone.utc))
    digest = compute_hash(audit_id, ts, action, record_id, actor, previous)
    conn.execute(
        "INSERT INTO audit_records (audit_id, timestamp_utc, action, record_id, actor, previous_hash, record_hash) "
        "VALUES (?,?,?,?,?,?,?)", (audit_id, ts, action, record_id, actor, previous, digest))
    return {"audit_id": audit_id, "timestamp_utc": ts, "action": action, "record_id": record_id,
            "actor": actor, "previous_hash": previous, "record_hash": digest}


@dataclass
class VerificationResult:
    valid: bool
    records_checked: int
    first_invalid_id: int | None
    reason: str
    head_hash: str | None

    def to_dict(self) -> dict:
        return asdict(self)


def list_audit_records(conn, limit: int | None = None, newest_first: bool = False) -> list[dict]:
    sql = "SELECT * FROM audit_records ORDER BY audit_id " + ("DESC" if newest_first else "ASC")
    params: tuple = ()
    if limit is not None:
        sql += " LIMIT ?"
        params = (int(limit),)
    return [dict(r) for r in conn.execute(sql, params)]


def verify_chain(conn) -> VerificationResult:
    """Check the whole chain and report the first invalid record, if any."""
    expected_id = 1
    expected_prev = GENESIS_HASH
    checked = 0
    head = None
    for row in conn.execute("SELECT * FROM audit_records ORDER BY audit_id"):
        rid = row["audit_id"]
        if rid != expected_id:
            return VerificationResult(
                False, checked, rid,
                f"record(s) missing: expected audit_id {expected_id} but found {rid}", head)
        if row["previous_hash"] != expected_prev:
            return VerificationResult(
                False, checked, rid,
                "invalid chain link: previous_hash does not match the preceding record's hash", head)
        recomputed = compute_hash(rid, row["timestamp_utc"], row["action"], row["record_id"],
                                  row["actor"], row["previous_hash"])
        if recomputed != row["record_hash"]:
            return VerificationResult(
                False, checked, rid,
                "record modified: stored hash does not match the recomputed hash of its contents", head)
        checked += 1
        head = row["record_hash"]
        expected_prev = row["record_hash"]
        expected_id += 1
    return VerificationResult(True, checked, None,
                              "chain is internally consistent" if checked else "audit trail is empty", head)


def get_checkpoint(conn) -> dict:
    """Snapshot to store OUTSIDE the database (see module docstring)."""
    row = conn.execute("SELECT audit_id, record_hash FROM audit_records ORDER BY audit_id DESC LIMIT 1").fetchone()
    return {
        "format": CHECKPOINT_FORMAT,
        "created_at_utc": fmt_utc(datetime.now(timezone.utc)),
        "head_audit_id": row["audit_id"] if row else 0,
        "head_hash": row["record_hash"] if row else GENESIS_HASH,
    }


def verify_against_checkpoint(conn, checkpoint: dict) -> VerificationResult:
    """Verify the chain AND that it still contains the checkpointed head.

    Catches what verify_chain alone cannot: truncation (latest records
    deleted) and a complete re-computed rewrite of history.
    """
    if not isinstance(checkpoint, dict) or checkpoint.get("format") != CHECKPOINT_FORMAT:
        return VerificationResult(False, 0, None, "not a valid SentinelLite checkpoint file", None)
    base = verify_chain(conn)
    if not base.valid:
        return base
    head_id = checkpoint.get("head_audit_id")
    head_hash = checkpoint.get("head_hash")
    if not isinstance(head_id, int) or not isinstance(head_hash, str):
        return VerificationResult(False, base.records_checked, None, "checkpoint file is malformed", base.head_hash)
    if head_id == 0:
        return VerificationResult(True, base.records_checked, None,
                                  "checkpoint was taken on an empty trail; chain is consistent", base.head_hash)
    row = conn.execute("SELECT record_hash FROM audit_records WHERE audit_id = ?", (head_id,)).fetchone()
    if row is None:
        return VerificationResult(False, base.records_checked, head_id,
                                  f"checkpointed record {head_id} is missing: the trail was truncated", base.head_hash)
    if row["record_hash"] != head_hash:
        return VerificationResult(False, base.records_checked, head_id,
                                  f"record {head_id} differs from the checkpoint: history was rewritten", base.head_hash)
    return VerificationResult(True, base.records_checked, None,
                              f"chain is consistent and matches the checkpoint at record {head_id}", base.head_hash)
