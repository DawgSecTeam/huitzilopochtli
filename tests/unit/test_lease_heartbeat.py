"""Lease heartbeats: the engine renews the portal lease of boxes it keeps.

The portal destroys any VM past its lease deadline. A live competition
heartbeats its pools: an engine-owned pool is renewed whole (bound boxes and
idle pre-warmed spares), an admin-pinned external pool only for the claims the
competition currently holds. A paused competition skips the heartbeat.
"""
import time

import pytest

from common.schema import SCHEMA_VERSION
from engine import claims, competition, pools, scenario as scenario_mod, sweeper, workshop
from engine.store import Store

TRYOUT_S = 10800


def _rubric(name):
    return {"schema_version": SCHEMA_VERSION, "scenario_name": name,
            "scenario_version": 1, "entries": []}


def _pool_spec(template=174, ttl=None):
    spec = {"template_vm_id": template, "template_vm_access_method": "ssh",
            "template_vm_username": "sysadmin", "template_vm_password": "asdf",
            "vm_count": 2}
    if ttl is not None:
        spec["guac_link_ttl_seconds"] = ttl
    return spec


@pytest.fixture()
def store(tmp_path):
    s = Store(str(tmp_path / "engine.db"))
    scenario_mod.save_scenario_record(s, _rubric("TtlComp"), {}, [])
    scenario_mod.save_scenario_record(s, _rubric("TtlPool"), {}, [],
                                      _pool_spec())
    scenario_mod.save_scenario_record(s, _rubric("TtlPoolLong"), {}, [],
                                      _pool_spec(ttl=14400))
    return s


@pytest.fixture()
def portal_env(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_SECRET", "s3cret")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(pools.DEFAULT_RUNTIME, "heartbeat_last", {})
    monkeypatch.setattr(pools, "_PIN_CACHE", {})


def _live(store, slug, scenario, duration_s, pool_code=None):
    c = competition.create_competition(
        store, slug=slug, name=slug.title(), scenario_name=scenario,
        scenario_version=1, max_players=8, duration_s=duration_s,
        workshop_pool_code=pool_code)
    store.start_competition(c.id)
    return store.get_competition(c.id)


def _player(store, comp, name="Ada"):
    p, _code, err = competition.create_player_with_code(store, comp, name, b"secret")
    assert err is None
    return store.get_player(p.player_id)


def _bound(store, comp, name="Ada", *, claim_uid="u-Ada"):
    p, _code, _err = competition.create_player_with_code(
        store, comp, name, b"secret")
    store.update_player(p.player_id, box_id=f"box-{name}", status="running",
                        ends_at=time.time() + 3600,
                        claim_url=f"http://portal/r/{name}",
                        claim_uid=claim_uid,
                        claim_expires_at=time.time() + 600)
    return store.get_player(p.player_id)


def _fake_lease(monkeypatch):
    calls = []

    def lease(base, password, *, seconds, pool_code=None, uids=None, **kw):
        calls.append({"pool_code": pool_code,
                      "uids": sorted(uids or []), "seconds": seconds})
        entries = []
        if pool_code == "POOL1":
            entries = [{"uid": "u-Ada", "vmid": 201,
                        "expires_at": time.time() + seconds}]
        else:
            for i, uid in enumerate(sorted(uids or [])):
                entries.append({"uid": uid, "vmid": 200 + i,
                                "expires_at": time.time() + seconds})
        return {"renewed": len(entries), "entries": entries}

    monkeypatch.setattr(pools.workshop, "lease_vms", lease)
    return calls


def test_heartbeat_renews_an_owned_pool_whole(store, portal_env,
                                              monkeypatch):
    comp = _live(store, "hb-own", "TtlComp", TRYOUT_S, pool_code="POOL1")
    _bound(store, comp)
    calls = _fake_lease(monkeypatch)
    out = pools.heartbeat_pools(store, comp)
    assert out["renewed"] == 1
    assert calls == [{"pool_code": "POOL1", "uids": [],
                      "seconds": pools.heartbeat_lease_s()}]


def test_heartbeat_skips_a_paused_competition(store, portal_env, monkeypatch):
    comp = _live(store, "hb-pause", "TtlComp", TRYOUT_S, pool_code="POOL1")
    store.update_competition(comp.id, paused_at=time.time())
    calls = _fake_lease(monkeypatch)
    out = pools.heartbeat_pools(store, store.get_competition(comp.id))
    assert out["renewed"] == 0 and out["reason"] == "the competition is paused"
    assert calls == []


def test_heartbeat_is_throttled_unless_forced(store, portal_env, monkeypatch):
    comp = _live(store, "hb-throttle", "TtlComp", TRYOUT_S, pool_code="POOL1")
    _bound(store, comp)
    calls = _fake_lease(monkeypatch)
    now = time.time()
    assert pools.heartbeat_pools(store, comp, now=now)["renewed"] == 1
    out = pools.heartbeat_pools(store, comp, now=now + 1)
    assert out["reason"] == "heartbeat deferred"
    assert len(calls) == 1
    assert pools.heartbeat_pools(store, comp, now=now + 1, force=True)["renewed"] == 1
    assert len(calls) == 2


def test_heartbeat_of_a_pinned_external_pool_only_renews_bound_uids(
        store, portal_env, monkeypatch):
    comp = _live(store, "hb-pin", "TtlComp", TRYOUT_S)
    store.pin_competition_pool(comp.id, comp.scenario_name, "EXT1",
                               "External", owned=False)
    _bound(store, store.get_competition(comp.id), claim_uid="u-Ada")
    calls = _fake_lease(monkeypatch)
    out = pools.heartbeat_pools(store, store.get_competition(comp.id))
    assert out["renewed"] == 1
    assert calls[0]["pool_code"] is None and calls[0]["uids"] == ["u-Ada"]


def test_heartbeat_records_the_portal_deadline_locally(store, portal_env,
                                                       monkeypatch):
    comp = _live(store, "hb-writeback", "TtlComp", TRYOUT_S, pool_code="POOL1")
    player = _bound(store, comp)
    calls = _fake_lease(monkeypatch)
    out = pools.heartbeat_pools(store, comp)
    assert out["renewed"] == 1
    fresh = store.get_player(player.player_id)
    assert fresh.claim_expires_at >= time.time() + pools.heartbeat_lease_s() - 5


def test_heartbeat_reports_portal_errors_without_raising(store, portal_env,
                                                         monkeypatch):
    comp = _live(store, "hb-err", "TtlComp", TRYOUT_S, pool_code="POOL1")
    _bound(store, comp)

    def boom(*a, **k):
        raise workshop.WorkshopError("portal down")

    monkeypatch.setattr(pools.workshop, "lease_vms", boom)
    out = pools.heartbeat_pools(store, comp)
    assert out["renewed"] == 0
    assert out["errors"] and out["errors"][0]["pool_code"] == "POOL1"
    assert any(a.action == "competition_claim_heartbeat_failed"
               for a in store.list_audit(competition_id=comp.id))


def test_heartbeat_without_a_configured_portal_is_a_no_op(store, monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_URL", raising=False)
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", raising=False)
    comp = _live(store, "hb-none", "TtlComp", TRYOUT_S, pool_code="POOL1")
    out = pools.heartbeat_pools(store, comp)
    assert out["renewed"] == 0
    assert out["reason"] == "portal not configured"


def test_claim_sends_no_ttl_hint(store, portal_env, monkeypatch):
    comp = _live(store, "hb-claim", "TtlComp", TRYOUT_S)
    player = _player(store, comp)
    seen = {}

    def fake_claim(base, pool, **kw):
        seen.update(kw)
        return {"url": "http://portal/r/1", "open_url": "http://portal/r/1",
                "uid": "u1", "expires_at": time.time() + 7200}

    monkeypatch.setattr(claims.workshop, "claim_vm", fake_claim)
    monkeypatch.setattr(claims, "ensure_pool", lambda *a, **k: ("POOLX", None))
    assert claims.start(store, comp, player)["ok"] is True
    assert "min_ttl_seconds" not in seen


def test_a_provisioned_pool_keeps_the_configured_lifetime(store, portal_env,
                                                          monkeypatch):
    comp = _live(store, "hb-prov", "TtlPool", TRYOUT_S)
    sent = []
    monkeypatch.setattr(claims.workshop, "provision_pool",
                        lambda base, password, slug, spec, **kw:
                        sent.append(spec) or {"job_id": "j", "pool_code": "P"})
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **k: [])
    assert claims.ensure_pool(store, comp)[0] == "P"
    # The scenario's own value (or none) is passed through untouched.
    assert sent[0].get("guac_link_ttl_seconds") is None


def test_the_sweep_runs_the_heartbeat(store, portal_env, monkeypatch):
    comp = _live(store, "hb-sweep", "TtlComp", TRYOUT_S, pool_code="POOL1")
    _bound(store, comp)
    calls = _fake_lease(monkeypatch)
    monkeypatch.setattr(sweeper, "autowarm_tick", lambda *a, **k: None)
    monkeypatch.setattr(claims.workshop, "release_vm", lambda *a, **k: {})
    monkeypatch.setattr(claims.workshop, "poll_ticket", lambda *a, **k: {})
    sweeper.sweep(store, b"secret")
    assert calls, "the sweep renewed the lease"
    assert sweeper.sweep(store, b"secret") is not None  # cooldown, no storm
    assert len(calls) == 1
