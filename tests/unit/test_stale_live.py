"""Stale live competition detection is warning-only."""
import json

from engine import competition, sweeper, web
from engine.store import CompetitionRecord, Store


def _seed(tmp_path):
    store = Store(str(tmp_path / "e.db"))
    store.save_scenario(
        "Demo", 1, json.dumps({"scenario_name": "Demo", "scenario_version": 1,
                               "entries": []}),
        json.dumps({"events": []}), "[]", None)
    comp = competition.create_competition(
        store, slug="demo", name="Demo", scenario_name="Demo",
        scenario_version=1, max_players=4, duration_s=600)
    store.start_competition(comp.id)
    player, _code, err = competition.create_player_with_code(
        store, store.get_competition(comp.id), "Ada", b"secret")
    assert err is None
    store.update_player(player.player_id, status="finished",
                        started_at=100.0, ends_at=500.0, finished_at=500.0)
    return store, store.get_competition(comp.id)


def test_live_without_active_run_is_stale_even_if_joins_are_open(tmp_path):
    import time
    store, comp = _seed(tmp_path)
    assert comp.join_open is True
    base = time.time()
    reason = competition.stale_live_reason(store, comp, now=base + 2000)
    assert reason and "no active run" in reason
    assert "join_open=yes" in reason
    assert competition.stale_live_reason(store, comp, now=base + 10) is None


def test_stale_warning_audits_once_and_does_not_end(tmp_path):
    import time
    store, comp = _seed(tmp_path)
    base = time.time()
    stats = {}
    sweeper._warn_stale_live(store, comp, base + 2000, stats)
    sweeper._warn_stale_live(store, comp, base + 2010, stats)
    audits = [a for a in store.list_audit() if a.action == "competition_stale_live"]
    assert len(audits) == 1
    assert store.get_competition(comp.id).status == "live"


def test_admin_page_renders_stale_warning():
    comp = CompetitionRecord(
        id="c1", slug="demo", name="Demo", scenario_name="Demo",
        scenario_version=1, status="live", join_open=True, max_players=4,
        duration_s=600, workshop_pool_code=None, theme_json=None,
        join_instructions=None, created_at=1.0, started_at=1.0, ended_at=None)
    page = web.admin_competition_page(
        comp, {"leaderboard": []}, [], "csrf", tab="overview",
        stale_warn="live competition has no active run for 2000s")
    assert "Stale live competition" in page
    assert "no active run" in page
