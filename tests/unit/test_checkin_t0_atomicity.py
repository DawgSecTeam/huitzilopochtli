"""Regression tests for #23: concurrent first check-ins must share one T0.

The redteam merge replaced the old read-then-write T0 handling in
engine/checkin.py (box.t0 read before the transaction) with
store.get_or_set_t0(): a guarded UPDATE ... WHERE t0 IS NULL followed by
a SELECT, both under the store lock and inside handle_checkin's
store.atomic() transaction, so concurrent first check-ins cannot anchor
the adversary schedule to different receipt times. These tests pin that
atomicity.
"""
import threading

from engine.store import Store


def test_concurrent_get_or_set_t0_shares_one_value(tmp_path):
    store = Store(str(tmp_path / "t0.db"))
    store.create_box("box-1", "pubkey", "scenario-a")
    barrier = threading.Barrier(8)
    results = []

    def worker(i):
        barrier.wait()
        results.append(store.get_or_set_t0("box-1", 1000.0 + i))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # Every racing caller observed the same authoritative T0 (whichever
    # writer won the guarded UPDATE), not their own receipt time.
    assert len(results) == 8
    assert len(set(results)) == 1
    assert store.get_box("box-1").t0 == results[0]


def test_get_or_set_t0_never_overwrites_an_existing_t0(tmp_path):
    store = Store(str(tmp_path / "t0.db"))
    store.create_box("box-1", "pubkey", "scenario-a", t0=42.0)
    assert store.get_or_set_t0("box-1", 9999.0) == 42.0
    assert store.get_box("box-1").t0 == 42.0


def test_set_t0_if_unset_never_overwrites(tmp_path):
    store = Store(str(tmp_path / "t0.db"))
    store.create_box("box-1", "pubkey", "scenario-a", t0=42.0)
    store.set_t0_if_unset("box-1", 9999.0)
    assert store.get_box("box-1").t0 == 42.0
