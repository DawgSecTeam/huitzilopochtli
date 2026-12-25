"""H-07: audit log retention bound + per-row HMAC tamper-evidence chain.

Covers engine/audit_chain.py, the chained add_audit / verify_audit_chain /
retention trim in engine/store.py, the chain backfill migration in
engine/store_migrations.py, and the SQL-side competition filter that replaced
the silent 2000-row scan window in the admin audit views.
"""
import json
import os
import sqlite3

import pytest

from engine import audit_chain
from engine.store import Store


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "audit.db"))
    yield s
    s.close()


def _raw(store, sql, args=()):
    return store._conn.execute(sql, args).fetchall()


def _tamper(store, sql, args=()):
    """Edit the DB the way an attacker with file access would: triggers dropped."""
    store._conn.execute("DROP TRIGGER IF EXISTS audit_log_append_only_update")
    store._conn.execute("DROP TRIGGER IF EXISTS audit_log_append_only_delete")
    store._conn.execute(sql, args)
    store._conn.commit()


# --- chain writing and verification --------------------------------------


def test_new_rows_carry_chain_macs_and_verify_clean(store):
    store.add_audit("a", "one", competition_id="c1")
    store.add_audit("b", "two", competition_id="c1", player_id="p1",
                    details_json='{"k": "v"}', remote_addr="10.0.0.7")
    rows = _raw(store, "SELECT prev_mac, mac FROM audit_log ORDER BY id")
    assert all(r["mac"] and r["prev_mac"] for r in rows)
    assert rows[0]["prev_mac"] == audit_chain.GENESIS_MAC
    assert rows[1]["prev_mac"] == rows[0]["mac"]
    report = store.verify_audit_chain()
    assert report["ok"] is True and report["rows"] == 2


def test_chain_is_deterministic_for_same_content(store):
    store.add_audit("a", "one", details_json='{"x": 1}')
    mac = _raw(store, "SELECT mac FROM audit_log")[0]["mac"]
    expected = audit_chain.chain_mac(
        store._audit_chain_key(), audit_chain.GENESIS_MAC,
        _raw(store, "SELECT ts FROM audit_log")[0]["ts"],
        "a", "one", None, None, '{"x": 1}', None)
    assert mac == expected


def test_content_tamper_is_detected(store):
    store.add_audit("a", "one")
    store.add_audit("b", "two")
    _tamper(store, "UPDATE audit_log SET actor = 'mallory' WHERE id = 1")
    report = store.verify_audit_chain()
    assert report["ok"] is False
    assert any(b["id"] == 1 and b["reason"] == "content mac mismatch"
               for b in report["broken"])


def test_mid_chain_deletion_is_detected(store):
    for i in range(5):
        store.add_audit("a", f"e{i}")
    _tamper(store, "DELETE FROM audit_log WHERE id = 3")
    report = store.verify_audit_chain()
    assert report["ok"] is False
    # The row after the gap no longer links to its predecessor.
    assert any(b["reason"] == "chain link mismatch" for b in report["broken"])


def test_mac_nullled_is_detected(store):
    store.add_audit("a", "one")
    store.add_audit("b", "two")
    _tamper(store, "UPDATE audit_log SET mac = NULL WHERE id = 2")
    report = store.verify_audit_chain()
    assert report["ok"] is False
    assert any(b["reason"] == "missing chain mac" for b in report["broken"])


def test_chain_survives_reopen_with_same_key(store, tmp_path):
    store.add_audit("a", "one")
    store.add_audit("b", "two")
    path = store._db_path
    store.close()
    reopened = Store(path)
    try:
        assert reopened.verify_audit_chain()["ok"] is True
        reopened.add_audit("c", "three")
        assert reopened.verify_audit_chain()["ok"] is True
    finally:
        reopened.close()


def test_key_change_is_detected(store, tmp_path, monkeypatch, capsys):
    store.add_audit("a", "one")
    path = store._db_path
    store.close()
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_KEY", "x" * 40)
    reopened = Store(path)
    try:
        report = reopened.verify_audit_chain()
        assert report["ok"] is False
    finally:
        reopened.close()
    assert "audit chain key changed" in capsys.readouterr().err


def test_env_audit_key_is_used_when_set(tmp_path, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_KEY", "k" * 40)
    s = Store(str(tmp_path / "envkey.db"))
    try:
        assert s._audit_chain_key() == b"k" * 40
        # No generated key is persisted when the env provides one.
        assert s.get_meta("audit_chain_key") is None
    finally:
        s.close()


# --- append-only triggers still hold --------------------------------------


def test_update_and_delete_still_abort_without_the_gate(store):
    store.add_audit("a", "one")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._conn.execute("UPDATE audit_log SET actor = 'x'")
    store._conn.rollback()
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._conn.execute("DELETE FROM audit_log")
    store._conn.rollback()


def test_trim_gate_never_persists(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_RETENTION", "3")
    for i in range(10):
        store.add_audit("a", f"e{i}")
    assert _raw(store, "SELECT * FROM engine_meta WHERE key = 'audit_trim_gate'") == []


# --- retention bound -------------------------------------------------------


def test_retention_trims_oldest_and_keeps_newest(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_RETENTION", "5")
    for i in range(20):
        store.add_audit("a", f"e{i}")
    actions = [r["action"] for r in _raw(store, "SELECT action FROM audit_log ORDER BY id")]
    # The newest rows survive; e0..e~13 were trimmed.
    assert "e19" in actions and "e0" not in actions
    assert len(actions) <= 5 + 5  # bound plus trim notices


def test_chain_verifies_after_retention_trim(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_RETENTION", "4")
    for i in range(15):
        store.add_audit("a", f"e{i}")
    report = store.verify_audit_chain()
    assert report["ok"] is True, report


def test_trim_leaves_a_chained_notice(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_RETENTION", "3")
    for i in range(10):
        store.add_audit("a", f"e{i}")
    notices = _raw(store, "SELECT details_json FROM audit_log "
                          "WHERE action = 'audit_retention_trim'")
    assert notices, "a trim must leave an audit note for disputes"
    details = json.loads(notices[0]["details_json"])
    assert details["retention"] == 3 and details["deleted"] > 0


def test_under_the_bound_nothing_is_trimmed(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_RETENTION", "100")
    for i in range(10):
        store.add_audit("a", f"e{i}")
    assert len(_raw(store, "SELECT id FROM audit_log")) == 10
    assert _raw(store, "SELECT id FROM audit_log WHERE action = 'audit_retention_trim'") == []


def test_malformed_retention_env_falls_back_to_default(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_RETENTION", "not-a-number")
    assert audit_chain.audit_retention() == audit_chain.DEFAULT_AUDIT_RETENTION


def test_retention_never_drops_below_one(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_RETENTION", "0")
    assert audit_chain.audit_retention() == 1


def test_trim_inside_outer_atomic_rolls_back_with_it(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_AUDIT_RETENTION", "2")
    for i in range(5):
        store.add_audit("a", f"e{i}")
    before = len(_raw(store, "SELECT id FROM audit_log"))
    with pytest.raises(RuntimeError):
        with store.atomic():
            for i in range(10):
                store.add_audit("a", f"x{i}")
            raise RuntimeError("rollback")
    after = len(_raw(store, "SELECT id FROM audit_log"))
    assert after == before
    assert _raw(store, "SELECT * FROM engine_meta WHERE key = 'audit_trim_gate'") == []


# --- legacy backfill migration ---------------------------------------------


def _legacy_db(path, rows=3, with_mac_columns=False):
    conn = sqlite3.connect(str(path))
    mac_cols = ", prev_mac TEXT, mac TEXT" if with_mac_columns else ""
    conn.executescript(f"""
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    competition_id TEXT, player_id TEXT, details_json TEXT, remote_addr TEXT{mac_cols});
CREATE TRIGGER audit_log_append_only_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_append_only_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
""")
    for i in range(rows):
        conn.execute(
            "INSERT INTO audit_log (ts, actor, action, competition_id) "
            "VALUES (?, ?, ?, ?)", (float(i), f"old-{i}", f"e{i}", "c1"))
    conn.commit()
    conn.close()


def test_prechain_history_is_backfilled_and_verifies(tmp_path):
    path = tmp_path / "legacy.db"
    _legacy_db(path, rows=4)
    s = Store(str(path))
    try:
        rows = _raw(s, "SELECT id, mac FROM audit_log ORDER BY id")
        assert [r["id"] for r in rows] == [1, 2, 3, 4]
        assert all(r["mac"] for r in rows), "every legacy row must be chained"
        assert s.verify_audit_chain()["ok"] is True
        s.add_audit("new", "n1")
        assert s.verify_audit_chain()["ok"] is True
        # Append-only still holds after the rebuild.
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            s._conn.execute("DELETE FROM audit_log")
        s._conn.rollback()
    finally:
        s.close()


def test_backfilled_db_with_mac_columns_null_is_rechained(tmp_path):
    path = tmp_path / "half.db"
    _legacy_db(path, rows=3, with_mac_columns=True)
    s = Store(str(path))
    try:
        assert s.verify_audit_chain()["ok"] is True
        assert all(r["mac"] for r in _raw(s, "SELECT mac FROM audit_log"))
    finally:
        s.close()


def test_second_open_does_not_rebuild_again(tmp_path):
    path = tmp_path / "legacy2.db"
    _legacy_db(path, rows=2)
    s = Store(str(path))
    s.add_audit("new", "n1")
    s.close()
    s2 = Store(str(path))
    try:
        # Ids continue monotonically; no duplicate rebuild renamed anything.
        ids = [r["id"] for r in _raw(s2, "SELECT id FROM audit_log ORDER BY id")]
        assert ids == sorted(ids) and len(ids) == len(set(ids))
        assert s2.verify_audit_chain()["ok"] is True
    finally:
        s2.close()


# --- SQL-side competition filter (replaces the 2000-row scan window) -------


def test_competition_filter_reads_past_the_old_scan_window(store):
    # Old behavior: a filtered view scanned only the newest 2000 rows, so
    # older matching rows were silently invisible. The filter now runs in SQL.
    store.add_audit("a", "target", competition_id="c-target")
    for i in range(50):
        store.add_audit("a", f"filler{i}", competition_id="c-other")
    rows = store.list_audit(limit=10, competition_id="c-target")
    assert [r.action for r in rows] == ["target"]


def test_list_audit_records_carry_chain_fields(store):
    store.add_audit("a", "one")
    row = store.list_audit(limit=1)[0]
    assert row.mac and row.prev_mac == audit_chain.GENESIS_MAC
