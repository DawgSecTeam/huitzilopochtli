"""Claim TTL >= run length (tryout pool: bound boxes were reaped mid-run).

The workshop portal expires every claimed VM on a clock of its own
(``guac_link_ttl_seconds``, 2h by default) and its reaper destroys whatever is
past it -- bound boxes included. The engine owns the run clock, so it has to
say how long a box is needed: at claim time (``min_ttl_seconds``), at pool
provisioning time (a run-aware TTL in the spec), and, as a safety net for
pools that predate both, by bumping the portal clock of anything still tight
while it sweeps.
"""
import time

import pytest

from common.schema import SCHEMA_VERSION
from engine import claims, competition, pools, scenario as scenario_mod, sweeper, workshop
from engine.store import Store

TRYOUT_S = 10800  # the Dec-12 tryout: 3h runs against a 2h pool clock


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
    monkeypatch.setattr(pools.DEFAULT_RUNTIME, "headroom_last", {})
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


# --- the derived floor -------------------------------------------------

def test_a_three_hour_run_needs_a_three_hour_claim_clock(store):
    comp = _live(store, "ttl-tryout", "TtlComp", TRYOUT_S)
    ttl = pools.claim_ttl_floor_s(comp)
    assert ttl >= comp.duration_s, "a bound box must outlive its run"
    # ... and the release grace the sweeper waits before letting it go.
    assert ttl == TRYOUT_S + int(pools.post_run_grace_s()) + pools.CLAIM_TTL_SLACK_S


def test_the_floor_is_the_portal_default_when_the_run_is_shorter(store):
    comp = _live(store, "ttl-short", "TtlComp", 900)
    assert pools.claim_ttl_floor_s(comp) == pools.PORTAL_DEFAULT_CLAIM_TTL_S
    assert pools.claim_ttl_floor_s(comp) >= comp.duration_s


def test_an_unknown_run_length_keeps_the_existing_default():
    """No competition row, no usable clock: the claim is exactly what it was."""
    for comp in (None,
                 type("C", (), {"duration_s": None})(),
                 type("C", (), {"duration_s": 0})(),
                 type("C", (), {"duration_s": -TRYOUT_S})(),
                 type("C", (), {"duration_s": "10800"})(),
                 type("C", (), {"duration_s": True})()):
        assert pools.claim_ttl_floor_s(comp) == pools.PORTAL_DEFAULT_CLAIM_TTL_S


def test_a_seat_already_running_needs_only_what_is_left(store):
    comp = _live(store, "ttl-second-box", "TtlComp", TRYOUT_S)
    now = time.time()
    ttl = pools.claim_ttl_floor_s(comp, now + 1200, now=now)
    assert ttl >= 1200 + pools.CLAIM_TTL_SLACK_S
    assert ttl < TRYOUT_S, "a mid-run claim must not gift a whole extra run"
    # A clock that already ran out is not a run length; fall back to the full one.
    assert pools.claim_ttl_floor_s(comp, now - 60, now=now) == \
        pools.claim_ttl_floor_s(comp)


def test_a_stored_claim_ttl_only_ever_extends_the_pool_clock(store):
    spec = _pool_spec(ttl=14400)
    comp = _live(store, "ttl-pool-long", "TtlPoolLong", TRYOUT_S)
    assert pools.pool_claim_ttl_s(spec, comp) == 14400
    assert pools.pool_claim_ttl_s({}, comp) >= TRYOUT_S
    assert pools.pool_claim_ttl_s({"guac_link_ttl_seconds": "junk"}, comp) >= TRYOUT_S


# --- claim time --------------------------------------------------------

def test_a_claim_tells_the_portal_the_run_length(store, portal_env,
                                                 monkeypatch):
    comp = _live(store, "ttl-claim", "TtlComp", TRYOUT_S)
    player = _player(store, comp)
    seen = {}

    def fake_claim(base, pool, **kw):
        seen.update(kw)
        return {"url": "http://portal/r/1", "open_url": "http://portal/r/1",
                "uid": "u1", "expires_at": time.time() + kw["min_ttl_seconds"]}

    monkeypatch.setattr(claims.workshop, "claim_vm", fake_claim)
    monkeypatch.setattr(claims, "ensure_pool", lambda *a, **k: ("POOLX", None))
    assert claims.start(store, comp, player)["ok"] is True
    assert seen["min_ttl_seconds"] >= comp.duration_s
    assert seen["min_ttl_seconds"] == TRYOUT_S + int(pools.post_run_grace_s()) \
        + pools.CLAIM_TTL_SLACK_S


def test_the_claim_hint_survives_a_pool_that_vanished_mid_claim(store, portal_env,
                                                                monkeypatch):
    """The unknown-code retry provisions a fresh pool: the retry claim still
    has to carry the run length."""
    comp = _live(store, "ttl-retry", "TtlPool", TRYOUT_S)
    player = _player(store, comp)
    calls = []

    def fake_claim(base, pool, **kw):
        calls.append(kw.get("min_ttl_seconds"))
        if len(calls) == 1:
            raise workshop.WorkshopError("Unknown code.")
        return {"url": "http://portal/r/1", "uid": "u1",
                "expires_at": time.time() + 7200}

    monkeypatch.setattr(claims.workshop, "claim_vm", fake_claim)
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **k: [])
    monkeypatch.setattr(claims.workshop, "delete_pool", lambda *a, **k: None)
    monkeypatch.setattr(pools._pqueue.DEFAULT_QUEUE, "create",
                        lambda *a, **k: "POOLNEW")
    out = claims.start(store, comp, player)
    assert out["ok"] is True
    assert calls == [TRYOUT_S + int(pools.post_run_grace_s())
                     + pools.CLAIM_TTL_SLACK_S] * 2


# --- provision time ----------------------------------------------------

def test_a_pool_is_provisioned_with_a_run_aware_ttl(store, portal_env,
                                                    monkeypatch):
    comp = _live(store, "ttl-provision", "TtlPool", TRYOUT_S)
    sent = []

    def fake_provision(base, password, slug, spec, **kw):
        sent.append(spec)
        return {"job_id": "j1", "pool_code": "NEWPW"}

    monkeypatch.setattr(claims.workshop, "provision_pool", fake_provision)
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **k: [])
    assert claims.ensure_pool(store, comp)[0] == "NEWPW"
    assert sent[0]["guac_link_ttl_seconds"] >= TRYOUT_S
    assert sent[0]["template_vm_id"] == 174, "the rest of the spec is untouched"


def test_pool_provisioning_keeps_a_longer_configured_ttl(store, portal_env,
                                                         monkeypatch):
    comp = _live(store, "ttl-provision-long", "TtlPoolLong", TRYOUT_S)
    sent = []
    monkeypatch.setattr(claims.workshop, "provision_pool",
                        lambda base, password, slug, spec, **kw:
                        sent.append(spec) or {"job_id": "j", "pool_code": "P"})
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **k: [])
    assert claims.ensure_pool(store, comp)[0] == "P"
    assert sent[0]["guac_link_ttl_seconds"] == 14400


# --- the sweep safety net ----------------------------------------------

def _bound(store, comp, name, *, ends_at, claim_expires_at):
    player, _code, _err = competition.create_player_with_code(
        store, comp, name, b"secret")
    store.update_player(player.player_id, box_id=f"box-{name}",
                        status="running", ends_at=ends_at,
                        claim_url=f"http://portal/r/{name}",
                        claim_uid=f"u-{name}",
                        claim_expires_at=claim_expires_at)
    return store.get_player(player.player_id)


def _fake_listing(monkeypatch, comp, vmids=(201,)):
    """The portal's VM listing for this competition's own pool, plus a clone
    belonging to someone else that must never be touched."""
    pool_name = pools.pool_name_for(comp)
    rows = [{"vmid": v, "student_id": f"{pool_name}-{i}"}
            for i, v in enumerate(vmids, 1)]
    rows.append({"vmid": 901, "student_id": "huitz-ranked-other-1"})
    monkeypatch.setattr(claims.workshop, "list_vms", lambda *a, **k: rows)
    bumped = []
    monkeypatch.setattr(claims.workshop, "extend_vms",
                        lambda base, pw, vm, hours, **k: bumped.append(
                            (sorted(vm), hours)) or [{"vmid": v, "ok": True}
                                                     for v in vm])
    return bumped


def test_a_bound_box_whose_clock_lands_inside_the_run_is_bumped(store, portal_env,
                                                                monkeypatch):
    """The production shape: pool minted at the 2h default, 3h run clock."""
    comp = _live(store, "ttl-sweep", "TtlComp", TRYOUT_S, pool_code="POOL1")
    _bound(store, comp, "Ada", ends_at=time.time() + 3600,
           claim_expires_at=time.time() + 600)
    bumped = _fake_listing(monkeypatch, comp)
    out = claims.ensure_bound_claim_headroom(store, comp)
    assert out["bumped"] is True
    assert out["hours"] >= 2, "must clear the run deadline plus margin"
    assert bumped[0][0] == [201]


def test_a_run_aware_claim_leaves_the_sweep_off_the_portal(store, portal_env,
                                                           monkeypatch):
    """With the claim-time hint in place the clock already clears the run: the
    safety net must not touch the portal at all."""
    comp = _live(store, "ttl-sweep-ok", "TtlComp", TRYOUT_S, pool_code="POOL1")
    _bound(store, comp, "Ada", ends_at=time.time() + 3600,
           claim_expires_at=time.time() + pools.claim_ttl_floor_s(comp))

    def boom(*a, **k):
        raise AssertionError("no portal call while the claim has headroom")

    monkeypatch.setattr(claims.workshop, "list_vms", boom)
    out = claims.ensure_bound_claim_headroom(store, comp)
    assert out == {"bumped": False,
                   "reason": "portal reclaim clocks have headroom"}


def test_the_sweep_runs_the_headroom_check(store, portal_env, monkeypatch):
    """End to end: a sweep of a live competition notices the short clock."""
    comp = _live(store, "ttl-sweep-sweep", "TtlComp", TRYOUT_S, pool_code="POOL1")
    _bound(store, comp, "Ada", ends_at=time.time() + 3600,
           claim_expires_at=time.time() + 600)
    bumped = _fake_listing(monkeypatch, comp)
    monkeypatch.setattr(sweeper, "autowarm_tick", lambda *a, **k: None)
    monkeypatch.setattr(claims.workshop, "release_vm", lambda *a, **k: {})
    monkeypatch.setattr(claims.workshop, "poll_ticket", lambda *a, **k: {})
    claims.sweep(store, b"secret")
    assert bumped, "the sweep bumped the portal clock of the bound box"
    assert claims.sweep(store, b"secret") is not None  # cooldown, no second storm
    assert len(bumped) == 1


def test_an_overtime_bump_cannot_leave_a_box_short(store, portal_env, monkeypatch):
    """The overtime path shares the sizing: fifteen minutes of overtime onto a
    deadline the portal clock already undercuts must clear the new deadline."""
    comp = _live(store, "ttl-overtime", "TtlComp", TRYOUT_S, pool_code="POOL1")
    _bound(store, comp, "Ada", ends_at=time.time() + 10 * 3600,
           claim_expires_at=time.time() + 2 * 3600)
    bumped = _fake_listing(monkeypatch, comp)
    out = claims.extend_pool_expiry(store, comp, 900)
    assert out["bumped"] is True
    assert out["hours"] >= 11
    assert bumped
