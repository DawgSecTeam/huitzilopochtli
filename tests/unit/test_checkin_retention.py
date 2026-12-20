"""Regression tests for #136/#101: the checkins table must stay bounded.

save_checkin() appends a receipt per check-in and the engine never reads the
table back, so without a retention bound a chatty box grows the database
forever. The fix keeps only the most recent N receipts per box (N from
HUITZILOPOCHTLI_CHECKIN_RETENTION, default 500).
"""
import pytest

from engine.store import Store


@pytest.fixture
def store(tmp_path):
    return Store(str(tmp_path / "retention.db"))


def _seqs(store, box_id):
    cur = store._conn.execute(
        "SELECT seq FROM checkins WHERE box_id = ? ORDER BY seq", (box_id,))
    return [row["seq"] for row in cur.fetchall()]


def test_checkins_trimmed_to_retention_bound(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_CHECKIN_RETENTION", "5")
    store.create_box("box-1", "pubkey", "scenario-a")
    for seq in range(1, 21):
        store.save_checkin("box-1", seq, float(seq), "{}")
    assert _seqs(store, "box-1") == [16, 17, 18, 19, 20]


def test_retention_is_per_box(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_CHECKIN_RETENTION", "3")
    store.create_box("box-1", "pubkey", "scenario-a")
    store.create_box("box-2", "pubkey", "scenario-a")
    for seq in range(1, 11):
        store.save_checkin("box-1", seq, float(seq), "{}")
        store.save_checkin("box-2", seq, float(seq), "{}")
    assert _seqs(store, "box-1") == [8, 9, 10]
    assert _seqs(store, "box-2") == [8, 9, 10]


def test_most_recent_receipts_are_the_ones_kept(store, monkeypatch):
    """Trimming keeps the highest seqs, not the lowest or a random subset."""
    monkeypatch.setenv("HUITZILOPOCHTLI_CHECKIN_RETENTION", "2")
    store.create_box("box-1", "pubkey", "scenario-a")
    for seq in (1, 2, 3, 4, 5):
        store.save_checkin("box-1", seq, float(seq), "{}")
    assert _seqs(store, "box-1") == [4, 5]


def test_under_the_bound_nothing_is_trimmed(store):
    store.create_box("box-1", "pubkey", "scenario-a")
    for seq in range(1, 6):
        store.save_checkin("box-1", seq, float(seq), "{}")
    assert _seqs(store, "box-1") == [1, 2, 3, 4, 5]


def test_malformed_retention_env_falls_back_to_default(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_CHECKIN_RETENTION", "not-a-number")
    store.create_box("box-1", "pubkey", "scenario-a")
    for seq in range(1, 4):
        store.save_checkin("box-1", seq, float(seq), "{}")
    assert _seqs(store, "box-1") == [1, 2, 3]


def test_retention_never_drops_below_one(store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_CHECKIN_RETENTION", "0")
    store.create_box("box-1", "pubkey", "scenario-a")
    store.save_checkin("box-1", 1, 1.0, "{}")
    store.save_checkin("box-1", 2, 2.0, "{}")
    assert _seqs(store, "box-1") == [2]
