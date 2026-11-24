import audit_integrity as audit
from helpers import raw_connection


def _fill(db, n=6):
    with db.transaction() as conn:
        for i in range(1, n + 1):
            audit.append_audit(conn, f"ACTION_{i}", f"REC-{i}", "tester")


def _tamper(db, sql, *params):
    """Act as a privileged attacker: bypass the app and drop the append-only triggers first."""
    conn = raw_connection(db.path)
    conn.execute("DROP TRIGGER IF EXISTS audit_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def _verify(db):
    with db.connect() as c:
        return audit.verify_chain(c)


def test_empty_chain_is_valid(db):
    r = _verify(db)
    assert r.valid and r.records_checked == 0


def test_chain_creation_links_records(db):
    _fill(db, 3)
    with db.connect() as c:
        rows = audit.list_audit_records(c)
    assert rows[0]["previous_hash"] == audit.GENESIS_HASH
    assert rows[1]["previous_hash"] == rows[0]["record_hash"] and rows[2]["previous_hash"] == rows[1]["record_hash"]
    assert [r["audit_id"] for r in rows] == [1, 2, 3]
    assert all(len(r["record_hash"]) == 64 for r in rows)


def test_hash_is_sha256_of_canonical_serialisation():
    a = audit.compute_hash(1, "t", "ACT", "R", "me", audit.GENESIS_HASH)
    assert a == audit.compute_hash(1, "t", "ACT", "R", "me", audit.GENESIS_HASH)
    for variant in [(2, "t", "ACT", "R", "me"), (1, "t2", "ACT", "R", "me"), (1, "t", "ACT2", "R", "me"),
                    (1, "t", "ACT", "R2", "me"), (1, "t", "ACT", None, "me"), (1, "t", "ACT", "R", "you")]:
        assert audit.compute_hash(*variant, audit.GENESIS_HASH) != a
    assert audit.compute_hash(1, "t", "ACT", "R", "me", "f" * 64) != a


def test_canonical_bytes_are_stable_and_ascii():
    b = audit.canonical_bytes(1, "t", "Ünï", None, "me", "0" * 64)
    assert b.isascii() and b'"record_id":null' in b and b.startswith(b'{"action"')


def test_valid_chain_verifies(db):
    _fill(db, 6)
    r = _verify(db)
    assert r.valid and r.records_checked == 6 and r.first_invalid_id is None and len(r.head_hash) == 64


def test_modified_record_detected_at_first_invalid_id(db):
    _fill(db, 6)
    _tamper(db, "UPDATE audit_records SET action='TAMPERED' WHERE audit_id=3")
    r = _verify(db)
    assert not r.valid and r.first_invalid_id == 3 and "modified" in r.reason and r.records_checked == 2


def test_missing_middle_record_detected(db):
    _fill(db, 6)
    _tamper(db, "DELETE FROM audit_records WHERE audit_id=3")
    r = _verify(db)
    assert not r.valid and r.first_invalid_id == 4 and "missing" in r.reason


def test_missing_first_record_detected(db):
    _fill(db, 3)
    _tamper(db, "DELETE FROM audit_records WHERE audit_id=1")
    r = _verify(db)
    assert not r.valid and r.first_invalid_id == 2


def test_invalid_chain_link_detected_even_if_own_hash_is_recomputed(db):
    _fill(db, 5)
    bogus_prev = "a" * 64
    with db.connect() as c:
        row = dict(c.execute("SELECT * FROM audit_records WHERE audit_id=3").fetchone())
    fixed = audit.compute_hash(3, row["timestamp_utc"], row["action"], row["record_id"], row["actor"], bogus_prev)
    _tamper(db, "UPDATE audit_records SET previous_hash=?, record_hash=? WHERE audit_id=3", bogus_prev, fixed)
    r = _verify(db)
    assert not r.valid and r.first_invalid_id == 3 and "chain link" in r.reason


def test_modified_hash_field_detected(db):
    _fill(db, 4)
    _tamper(db, "UPDATE audit_records SET record_hash=? WHERE audit_id=2", "b" * 64)
    assert _verify(db).first_invalid_id == 2


# ---- limitations, demonstrated honestly --------------------------------
def test_truncation_passes_chain_check_but_fails_checkpoint(db):
    _fill(db, 6)
    with db.connect() as c:
        cp = audit.get_checkpoint(c)
    _tamper(db, "DELETE FROM audit_records WHERE audit_id=6")
    with db.connect() as c:
        assert audit.verify_chain(c).valid                                  # known limitation of a bare chain
        res = audit.verify_against_checkpoint(c, cp)
    assert not res.valid and res.first_invalid_id == 6 and "truncated" in res.reason


def test_full_rewrite_with_recomputed_hashes_caught_only_by_checkpoint(db):
    _fill(db, 4)
    with db.connect() as c:
        cp = audit.get_checkpoint(c)
        rows = audit.list_audit_records(c)
    conn = raw_connection(db.path)
    conn.execute("DROP TRIGGER audit_no_update")
    prev = audit.GENESIS_HASH
    for r in rows:                                                          # attacker recomputes the entire chain
        action = "FORGED" if r["audit_id"] == 2 else r["action"]
        h = audit.compute_hash(r["audit_id"], r["timestamp_utc"], action, r["record_id"], r["actor"], prev)
        conn.execute("UPDATE audit_records SET action=?, previous_hash=?, record_hash=? WHERE audit_id=?",
                     (action, prev, h, r["audit_id"]))
        prev = h
    conn.commit()
    conn.close()
    with db.connect() as c:
        assert audit.verify_chain(c).valid                                  # perfectly consistent forgery
        res = audit.verify_against_checkpoint(c, cp)
    assert not res.valid and "rewritten" in res.reason


def test_checkpoint_accepts_legitimate_growth(db):
    _fill(db, 3)
    with db.connect() as c:
        cp = audit.get_checkpoint(c)
    _fill(db, 2)
    with db.connect() as c:
        assert audit.verify_against_checkpoint(c, cp).valid


def test_checkpoint_rejects_malformed_input(db):
    _fill(db, 2)
    with db.connect() as c:
        assert not audit.verify_against_checkpoint(c, {"nope": 1}).valid
        assert not audit.verify_against_checkpoint(c, {"format": audit.CHECKPOINT_FORMAT, "head_audit_id": "x", "head_hash": 1}).valid
