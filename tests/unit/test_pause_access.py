"""Competition pause: engine freeze, exact resume accounting, portal cut state.

No portal is required here — pool orchestration is monkeypatched; the HTTP /
fake-portal integration lives in tests/integration/test_pause_competition_http.py.
"""
import time

import pytest

from engine import adversary_oracle, claims, competition, pools, scenario as scenario_mod, sweeper
from engine.checkin import handle_checkin
from engine.store import Store

from tests.unit.test_competition import (
    _bundle, _checkin, _comp, _join, _rubric, _services,
)


def _store_with(tmp_path, rubric=None, services=None):
    s = Store(str(tmp_path / "engine.db"))
    scenario_mod.save_scenario_record(
        s, rubric or _rubric(), {}, services or _services())
    return s


@pytest.fixture()
def store(tmp_path):
    return _store_with(tmp_path)


def _slow_store(tmp_path):
    rubric = _rubric()
    rubric["entries"][1]["sla"] = {
        "interval_s": 60, "points_per_interval": 1,
        "hysteresis_fail_n": 1, "hysteresis_ok_n": 1,
        "max_intervals_per_checkin": 60,
    }
    services = _services()
    services[0]["interval_s"] = 60
    return _store_with(tmp_path, rubric, services)


_CUT_OK = {"complete": True, "pools": [{"pool_code": "ABCDE", "ok": True,
                                        "status": "done"}], "error": None}
_CUT_FAIL = {"complete": False, "pools": [{"pool_code": "ABCDE", "ok": False,
                                           "status": "error"}],
             "error": "portal unavailable"}


def _fake_portal(monkeypatch, pause=None, resume=None):
    calls = {"pause": 0, "resume": 0}
    if pause is not None:
        def fake_pause(store, comp, *, now=None, wait_s=None):
            calls["pause"] += 1
            return pause
        monkeypatch.setattr(pools, "pause_competition_pools", fake_pause)
    if resume is not None:
        def fake_resume(store, comp, *, paused_s=None, wait_s=None):
            calls["resume"] += 1
            return resume
        monkeypatch.setattr(pools, "resume_competition_pools", fake_resume)
    return calls


def test_pause_freezes_scoring_and_resume_pays_it_back(tmp_path, monkeypatch):
    store = _slow_store(tmp_path)
    comp = _comp(store)
    priv, box_id, _ = _join(store, comp)
    now = time.time()

    first = _checkin(store, priv, _bundle(box_id, 1), now)
    assert first.score.total == 10
    assert first.run_status == "running"
    player = store.get_player_by_box(box_id)
    old_ends = player.ends_at
    old_credited = store.get_sla_state(box_id, "svc_web").last_credited_at

    _fake_portal(monkeypatch, pause=_CUT_OK, resume=_CUT_OK)
    paused = competition.pause_competition(store, comp, actor="tester", now=now + 30)
    assert paused["state"] == "paused"
    assert competition.paused(store.get_competition(comp.id))

    # A check-in during the pause returns the frozen, pre-pause score and
    # changes no score/SLA/finish state, even with different evidence.
    frozen = _checkin(store, priv, _bundle(box_id, 2, banner="bad", web=False),
                      now + 120)
    assert frozen.run_status == "running"
    assert frozen.run_ends_at is None
    assert frozen.score.total == 10
    assert store.get_score(box_id)["total"] == 10
    player = store.get_player_by_box(box_id)
    assert player.status == "running" and player.finished_at is None
    assert store.get_sla_state(box_id, "svc_web").accrued_points == 0

    resumed = competition.resume_competition(
        store, store.get_competition(comp.id), actor="tester", now=now + 1830)
    assert resumed["ok"] is True
    assert resumed["paused_s"] == pytest.approx(1800.0, abs=1.0)
    comp = store.get_competition(comp.id)
    assert comp.paused_at is None and comp.pause_state == "none"
    player = store.get_player_by_box(box_id)
    assert player.ends_at == pytest.approx(old_ends + 1800.0, abs=2.0)
    assert player.pause_offset_s == pytest.approx(1800.0, abs=2.0)
    # SLA credit clock shifted by the pause: only the 30s before the pause and
    # 90s after resume count (2 intervals at 60s), never the paused 1800s.
    credited = store.get_sla_state(box_id, "svc_web").last_credited_at
    assert credited == pytest.approx(old_credited + 1800.0, abs=2.0)

    after = _checkin(store, priv, _bundle(box_id, 3), now + 1830 + 90)
    assert after.score.total == 12  # 10 hardening + 2 service intervals
    assert after.run_status == "running"


def test_pause_overrides_a_deadline_that_passes_inside_it(tmp_path, monkeypatch):
    store = _store_with(tmp_path)
    comp = _comp(store)
    priv, box_id, _ = _join(store, comp)
    now = time.time()
    store.update_player(store.get_player_by_box(box_id).player_id,
                        ends_at=now + 10)
    _fake_portal(monkeypatch, pause=_CUT_OK, resume=_CUT_OK)
    competition.pause_competition(store, comp, actor="tester", now=now)

    r = _checkin(store, priv, _bundle(box_id, 1), now + 600)
    assert r.run_status == "running"
    player = store.get_player_by_box(box_id)
    assert player.status == "running" and player.finished_at is None

    competition.resume_competition(
        store, store.get_competition(comp.id), actor="tester", now=now + 600)
    player = store.get_player_by_box(box_id)
    assert player.ends_at == pytest.approx(now + 610.0, abs=1.0)


def test_pause_and_resume_refusals_and_cut_failure(tmp_path, monkeypatch):
    store = _store_with(tmp_path)
    comp = _comp(store)
    _join(store, comp)

    with pytest.raises(competition.PauseRefused):
        competition.resume_competition(store, comp, actor="tester")

    calls = _fake_portal(monkeypatch, pause=_CUT_FAIL, resume=_CUT_OK)
    result = competition.pause_competition(store, comp, actor="tester")
    assert result["ok"] is False and result["state"] == "cut_failed"
    live = store.get_competition(comp.id)
    assert live.paused_at is not None and live.pause_state == "cut_failed"
    with pytest.raises(competition.PauseRefused):
        competition.pause_competition(store, live, actor="tester")

    # The sweeper retry path is allowed to re-drive a failed cut.
    calls2 = _fake_portal(monkeypatch, pause=_CUT_OK, resume=_CUT_OK)
    retried = competition.pause_competition(store, live, actor="system",
                                           retry=True)
    assert retried["state"] == "paused"
    assert calls2["pause"] == 1

    with pytest.raises(competition.PauseRefused):
        competition.pause_competition(store, store.get_competition(comp.id),
                                      actor="tester")


def test_failed_resume_keeps_the_freeze(tmp_path, monkeypatch):
    store = _store_with(tmp_path)
    comp = _comp(store)
    _join(store, comp)
    _fake_portal(monkeypatch, pause=_CUT_OK, resume=_CUT_FAIL)
    competition.pause_competition(store, comp, actor="tester")
    result = competition.resume_competition(
        store, store.get_competition(comp.id), actor="tester")
    assert result["ok"] is False
    live = store.get_competition(comp.id)
    assert live.paused_at is not None and live.pause_state == "resume_failed"


def test_paused_competition_blocks_claims_and_exposes_payload(tmp_path, monkeypatch):
    store = _store_with(tmp_path)
    comp = _comp(store)
    _, _, _ = _join(store, comp)
    player = store.list_players(comp.id)[0]
    _fake_portal(monkeypatch, pause=_CUT_OK, resume=_CUT_OK)
    competition.pause_competition(store, comp, actor="tester")

    assert claims._claim_open(store.get_competition(comp.id), player) is False
    start = claims.start(store, store.get_competition(comp.id),
                         store.get_player(player.player_id))
    assert start["ok"] is False
    assert "paused" in start["error"]
    payload = competition.public_competition_payload(
        store, store.get_competition(comp.id))
    assert payload["paused"] is True


def test_sweeper_and_scheduled_end_skip_paused(tmp_path, monkeypatch):
    store = _store_with(tmp_path)
    comp = _comp(store)
    _join(store, comp)
    # Make the run look finished and schedule an end in the past, then pause.
    player = store.list_players(comp.id)[0]
    store.update_player(player.player_id, status="finished", finished_at=time.time())
    store.update_competition(comp.id, auto_end=True,
                             scheduled_end_at=time.time() - 60)
    _fake_portal(monkeypatch, pause=_CUT_OK, resume=_CUT_OK)
    competition.pause_competition(store, comp, actor="tester")

    stats = {"auto_ended": 0}
    sweeper._maybe_auto_end(store, store.get_competition(comp.id),
                            time.time(), stats, portal_enabled=False)
    assert stats["auto_ended"] == 0
    ended = competition.sweep_scheduled_ends(store)
    assert ended == []
    assert store.get_competition(comp.id).status == "live"


def test_pause_offset_shifts_the_adversary_schedule(tmp_path, monkeypatch):
    store = _store_with(tmp_path)
    comp = _comp(store)
    priv, box_id, _ = _join(store, comp)
    now = time.time()
    _fake_portal(monkeypatch, pause=_CUT_OK, resume=_CUT_OK)
    competition.pause_competition(store, comp, actor="tester", now=now)
    competition.resume_competition(
        store, store.get_competition(comp.id), actor="tester", now=now + 300)

    seen = {}

    def capture(store_, box_id_, secret, event_pool, t0, received_at):
        seen["t0"] = t0
        return []

    monkeypatch.setattr(adversary_oracle, "due_directives", capture)
    _checkin(store, priv, _bundle(box_id, 2), now + 310)
    player = store.get_player_by_box(box_id)
    assert seen["t0"] == pytest.approx(player.started_at + 300.0, abs=2.0)


def test_pause_does_not_resurrect_a_finished_run(tmp_path, monkeypatch):
    store = _store_with(tmp_path)
    comp = _comp(store)
    priv, box_id, _ = _join(store, comp)
    now = time.time()
    player = store.get_player_by_box(box_id)
    store.update_player(player.player_id, status="finished",
                        finished_at=now - 10)
    _fake_portal(monkeypatch, pause=_CUT_OK, resume=_CUT_OK)
    competition.pause_competition(store, comp, actor="tester", now=now)

    r = _checkin(store, priv, _bundle(box_id, 2), now + 60)
    assert r.run_status == "finished"
    assert store.get_player_by_box(box_id).status == "finished"

    competition.resume_competition(
        store, store.get_competition(comp.id), actor="tester", now=now + 300)
    player = store.get_player_by_box(box_id)
    # The post-run investigation window moves with the pause.
    assert player.finished_at == pytest.approx(now + 290.0, abs=1.0)


def test_sweeper_retry_does_not_probe_rlock(monkeypatch):
    """The live pool lock is an RLock; probing .locked() broke every sweep."""
    from types import SimpleNamespace

    called = {}
    monkeypatch.setattr(
        competition, "resume_competition",
        lambda *a, **k: called.setdefault("resume", True))
    comp = SimpleNamespace(id="sweeper-rlock", pause_state="resume_failed")
    sweeper._retry_pause_work(object(), comp, time.time())
    assert called.get("resume") is True


def test_resume_portal_already_unpaused_is_complete(monkeypatch):
    """A slow portal resume that finished after the engine gave up must count."""
    from types import SimpleNamespace

    from engine import workshop

    err = workshop.WorkshopError("Pool is not paused.")
    err.status = 409

    def boom(*a, **k):
        raise err

    monkeypatch.setattr(pools.workshop, "resume_pool", boom)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")

    class _Store:
        def list_competition_pools(self, cid):
            return []

    comp = SimpleNamespace(id="already-resumed", workshop_pool_code="ABCDE")
    res = pools.resume_competition_pools(_Store(), comp, paused_s=12)
    assert res["complete"] is True
    assert res["pools"][0]["already_resumed"] is True

