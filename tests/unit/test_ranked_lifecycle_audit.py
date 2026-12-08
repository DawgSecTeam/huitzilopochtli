from contextlib import contextmanager
import threading
import time
from types import SimpleNamespace

import pytest

from debrief.digest import build_digest
from engine import checkin, claims, competition, pools, sweeper, workshop
from engine.store import Store
from tests.unit.test_post_run_release import _bundle, _checkin, _join, _rubric
from engine.scenario import save_scenario_record


def _event(store, slug="demo", *, multi=True):
    lineup = [("PostRun", 1), ("Second", 1)] if multi else None
    return store.create_competition(
        slug, slug, "PostRun", 1, 4, 60, scenarios=lineup, status="live",
        join_open=True)


def _seat(store, comp):
    player, code, error = competition.create_player_with_code(store, comp, "Ada", b"secret")
    assert not error
    return player, competition.hash_join_code(b"secret", code)


@pytest.fixture
def portal(monkeypatch):
    monkeypatch.setattr(workshop,
                        "provision_is_running", lambda *a, **kw: False)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "https://portal.invalid")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "test")


def test_managed_pool_names_and_external_pins_are_exclusive(portal, monkeypatch):
    store = Store(":memory:")
    first = _event(store)
    second = _event(store, "demo-second", multi=False)
    assert pools.managed_pool_name(first, "Second") != pools.managed_pool_name(second, "PostRun")
    assert pools.managed_pool_name(first, "Second") != pools.managed_pool_name(first, "Second!")
    for comp in (first, second):
        store.set_competition_pool_spec(comp.id, "PostRun", {"template_vm_id": 10})
    snapshot = {"name": "External", "config": {"template_vm_id": 20, "private": True, "dispenser": True}}
    monkeypatch.setattr(workshop, "pool_snapshot", lambda *a, **kw: snapshot)
    with pytest.raises(ValueError, match="ranked template"):
        pools.pin_existing_pool(store, first, "PostRun", "EXT")
    snapshot["config"]["template_vm_id"] = 10
    pools.pin_existing_pool(store, first, "PostRun", "EXT")
    with pytest.raises(ValueError, match="reserved"):
        pools.pin_existing_pool(store, second, "PostRun", "EXT")


def test_cleanup_keeps_anchor_on_failed_final_listing(portal, monkeypatch):
    store = Store(":memory:")
    comp = _event(store, multi=False)
    name = pools.managed_pool_name(comp, comp.scenario_name)
    store.pin_competition_pool(comp.id, comp.scenario_name, "P1", name)
    store.end_competition(comp.id)
    listing = [{"name": name, "code": "P1"}]
    monkeypatch.setattr(workshop, "list_pools", lambda *args: listing)
    monkeypatch.setattr(workshop, "delete_pool", lambda *args: listing.clear())
    attempts = iter([[], workshop.WorkshopError("listing failed")])

    def list_vmids(*args, **kwargs):
        value = next(attempts)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(pools, "_pool_vmids", list_vmids)
    assert pools.cleanup_pool(store, comp)["destroy_pending"]
    assert not store.delete_competition(comp.id)
    monkeypatch.setattr(pools, "_pool_vmids", lambda *args, **kwargs: [])
    assert not pools.cleanup_pool(store, comp)["destroy_pending"]
    assert store.delete_competition(comp.id)


def test_cleanup_waits_for_provisioning_and_matches_portal_display_label(portal, monkeypatch):
    store = Store(":memory:")
    comp = _event(store, multi=False)
    name = pools.managed_pool_name(comp, comp.scenario_name)
    store.pin_competition_pool(comp.id, comp.scenario_name, "P1", name)
    store.end_competition(comp.id)
    running = True
    monkeypatch.setattr(workshop, "provision_is_running", lambda *args: running)
    listing = [{"name": name, "code": "P1"}]
    vms = [{"vmid": 100, "pool": name, "student_id": name + "-1"},
           {"vmid": 101, "pool": "unrelated", "student_id": name + "-2"}]
    monkeypatch.setattr(workshop, "list_pools", lambda *args: listing)
    monkeypatch.setattr(workshop, "list_vms", lambda *args: list(vms))
    monkeypatch.setattr(workshop, "delete_pool", lambda *args: listing.clear())

    def destroy(_base, _password, ids):
        assert ids == [100]
        vms.pop(0)
        return {"status": "done"}

    monkeypatch.setattr(workshop, "destroy_vms", destroy)
    assert pools.cleanup_pool(store, comp)["destroy_pending"]
    assert len(vms) == 2
    running = False
    assert not pools.cleanup_pool(store, comp)["destroy_pending"]
    assert [v["vmid"] for v in vms] == [101]


def test_secondary_first_release_leaves_primary_claim_untouched(portal, monkeypatch):
    store = Store(":memory:")
    comp = _event(store)
    team, code = _seat(store, comp)
    store.set_player_claim(team.player_id, "https://portal.invalid/first", "first")
    secondary = store.get_run_slot(team.player_id, "Second")
    store.set_slot_claim(secondary.slot_id, "https://portal.invalid/second", "second")
    bound, team, _ = store.bind_player_box_atomic(code, "box-2", "key", "Second", 1)
    assert bound == "ok" and team.box_id is None and team.started_at is not None
    released = []
    monkeypatch.setattr(workshop, "release_vm", lambda base, uid: released.append(uid))
    assert claims.release_seat_claims(store, team, bound_only=True) == (1, False)
    assert released == ["second"]
    assert store.get_run_slot(team.player_id, "PostRun").claim_uid == "first"
    assert store.get_run_slot(team.player_id, "PostRun").box_released_at is None


def test_replacing_a_claim_blocks_the_old_vm_from_binding(portal, monkeypatch):
    store = Store(":memory:")
    comp = _event(store)
    team, code = _seat(store, comp)
    store.set_player_claim(team.player_id, "https://portal.invalid/first", "first")

    def release(_base, uid):
        assert uid == "first"
        status, _, _ = store.bind_player_box_atomic(code, "old", "key", "PostRun", 1)
        assert status == "replacing_box"

    monkeypatch.setattr(workshop, "release_vm", release)
    monkeypatch.setattr(claims, "start", lambda *a, **kw: {"ok": True})
    assert claims.reclaim(store, comp, team)["ok"]
    assert store.get_run_slot(team.player_id, "PostRun").status == "invited"
    assert store.get_box("old") is None


def test_remaining_slot_cannot_bind_after_shared_deadline():
    store = Store(":memory:")
    comp = _event(store)
    _team, code = _seat(store, comp)
    start = time.time()
    assert store.bind_player_box_atomic(code, "box-2", "key", "Second", 1, now=start)[0] == "ok"
    assert store.bind_player_box_atomic(code, "box-1", "key", "PostRun", 1, now=start + 60)[0] == "run_over"
    assert store.get_box("box-1") is None


def test_overtime_resumes_expired_seat_before_first_finished_checkin():
    store = Store(":memory:")
    comp = _event(store)
    team, code = _seat(store, comp)
    start = time.time()
    assert store.bind_player_box_atomic(code, "box-2", "key", "Second", 1, now=start)[0] == "ok"
    now = start + 180
    report = competition.extend_runs(store, comp, 60, now=now)
    assert [item["player_id"] for item in report["resumed"]] == [team.player_id]
    assert store.get_player(team.player_id).ends_at == now + 60


def test_checkin_uses_the_clock_inside_the_transaction(monkeypatch):
    store = Store(":memory:")
    save_scenario_record(store, _rubric(), {}, [])
    comp = _event(store, multi=False)
    priv, box = _join(store, comp)
    deadline = store.get_player_by_box(box).ends_at
    original = store.atomic
    now = deadline - 1

    @contextmanager
    def after_deadline():
        nonlocal now
        with original():
            now = deadline + 1
            yield

    from dataclasses import asdict
    from common import canon
    from common.crypto import signing

    bundle = _bundle(box, 1)
    monkeypatch.setattr(checkin, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(store, "atomic", after_deadline)
    result = checkin.handle_checkin(store, bundle, signing.sign(priv, canon.canonicalize(asdict(bundle))))
    assert result.run_status == "finished"
    assert store.get_score(box) is None


def test_archived_team_keeps_roster_total_and_frozen_checkins(tmp_path):
    path = tmp_path / "engine.db"
    store = Store(str(path))
    save_scenario_record(store, _rubric(), {}, [])
    comp = _event(store)
    priv, first = _join(store, comp)
    team = store.get_player_by_box(first)
    store.add_team_member(team.player_id, "Grace")
    assert store.bind_player_box_atomic(team.join_code_hash, "box-2", "key", "Second", 1)[0] == "ok"
    assert _checkin(store, priv, _bundle(first, 1), team.started_at + 1).score.total == 10
    store.upsert_score("box-2", "Second", 20)
    store.end_competition(comp.id)
    assert store.delete_competition(comp.id)
    result = _checkin(store, priv, _bundle(first, 2, banner="different"), team.started_at + 2)
    assert result.run_status == "ended"
    assert store.get_score(first)["total"] == 10
    report, = build_digest(path)
    assert report["team"]["score"]["total"] == 30
    assert report["team"]["members"] == ["Grace"]


def test_dispatch_sweep_keeps_other_events_moving(portal, monkeypatch):
    store = Store(":memory:")
    first = _event(store, "slow")
    second = _event(store, "fast")
    blocked, resume, ran = (threading.Event() for _ in range(3))

    def work(store_arg, comp, secret, now, stats):
        if comp.id == first.id:
            blocked.set()
            resume.wait(2)
        elif comp.id == second.id:
            ran.set()

    monkeypatch.setattr(sweeper, "_sweep_one", work)
    try:
        sweeper.dispatch_sweep(store, b"secret")
        assert blocked.wait(1) and ran.wait(1)
    finally:
        resume.set()
