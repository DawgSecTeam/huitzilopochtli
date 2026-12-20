"""Tests for the ranked VM claim lifecycle (engine/claims.py) and the
per-competition pool provisioning (engine/workshop.py)."""
import time

import pytest

from common.schema import SCHEMA_VERSION
from engine import claims, competition, pools, scenario as scenario_mod, workshop
from engine.store import Store


def _rubric(name="ClaimComp"):
    return {"schema_version": SCHEMA_VERSION, "scenario_name": name,
            "scenario_version": 1, "entries": []}


def _pool_spec(template=174):
    return {"template_vm_id": template, "template_vm_access_method": "ssh",
            "template_vm_username": "sysadmin", "template_vm_password": "asdf",
            "vm_count": 2}


@pytest.fixture()

def store(tmp_path):
    s = Store(str(tmp_path / "engine.db"))
    scenario_mod.save_scenario_record(s, _rubric(), {}, [])
    scenario_mod.save_scenario_record(s, _rubric("ClaimCompPool"), {}, [],
                                      _pool_spec())
    return s


@pytest.fixture()

def comp(store):
    c = competition.create_competition(
        store, slug="claim-comp", name="Claim Comp",
        scenario_name="ClaimComp", scenario_version=1,
        max_players=8, duration_s=3600, workshop_pool_code="POOL1")
    store.start_competition(c.id)
    return store.get_competition(c.id)


@pytest.fixture()

def comp_provisioned(store):
    """A live competition whose scenario carries a pool block and no pin."""
    c = competition.create_competition(
        store, slug="provision-me", name="Provision Me",
        scenario_name="ClaimCompPool", scenario_version=1,
        max_players=8, duration_s=3600)
    store.start_competition(c.id)
    return store.get_competition(c.id)


@pytest.fixture()

def player(store, comp):
    p, _code, err = competition.create_player_with_code(
        store, comp, "Ada", b"secret")
    assert err is None
    return store.get_player(p.player_id)


@pytest.fixture(autouse=True)

def portal_env(monkeypatch):
    monkeypatch.setattr(workshop,
                        "provision_is_running", lambda *a, **kw: False)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_SECRET", "s3cret")


def _portal_pool(code, name, template=174):
    """A /api/admin/pools row in the live portal's shape."""
    return {"code": code, "name": name, "available": 0, "total": 0,
            "in_use": 0, "last_used": 0, "count": 2,
            "config": {"template_vm_id": template, "pool_name": name,
                       "pool_code": code}}


def test_competition_pool_name_is_deterministic():
    assert workshop.competition_pool_name("cocoa-falls-demo") == \
        "huitz-ranked-cocoa-falls-demo"


def test_find_pool_by_name_matches_the_portal_row():
    pools = [_portal_pool("AAAAA", "other"), _portal_pool("BBBBB", "mine")]
    assert workshop.find_pool_by_name(pools, "mine")["code"] == "BBBBB"
    assert workshop.find_pool_by_name(pools, "nope") is None
    assert workshop.find_pool_by_name(["junk"], "mine") is None


def test_workshop_calls_identify_the_engine(monkeypatch):
    """Cloudflare 403s urllib's default UA (error 1010); every portal call must
    carry the engine's own User-Agent or claims/pre-deploy hit the WAF."""
    seen = {}

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b"[]"

    def fake_urlopen(req, timeout=None):
        seen["ua"] = req.get_header("User-agent")
        return _Resp()

    monkeypatch.setattr(workshop.urllib.request, "urlopen", fake_urlopen)
    assert workshop.list_pools("http://portal", "pw") == []
    assert seen["ua"] == workshop.USER_AGENT
    assert "urllib" not in (seen["ua"] or "").lower()


def test_provision_pool_passes_the_spec_and_captures_the_code(monkeypatch):
    sent = {}

    def fake_call(base, method, path, body, timeout, **kw):
        sent.update(body, _method=method, _path=path)
        return {"job_id": "j1"}

    monkeypatch.setattr(workshop, "_call", fake_call)
    monkeypatch.setattr(workshop, "list_pools",
                        lambda *a, **kw: [_portal_pool("NEWPW",
                                                       "huitz-ranked-x")])
    out = workshop.provision_pool("http://portal", "pw", "x",
                                  _pool_spec(template=183))
    assert out == {"job_id": "j1", "pool_code": "NEWPW"}
    assert (sent["_method"], sent["_path"]) == ("POST", "/api/admin/provision")
    assert sent["pool_name"] == "huitz-ranked-x"
    assert sent["template_vm_id"] == 183
    assert sent["template_vm_password"] == "asdf"
    assert sent["vm_count"] == 2 and sent["guac_link_ttl_seconds"] == 7200
    assert sent["dispenser"] is True and sent["private"] is True
    assert sent["group"] == "Challenge"


def test_ensure_pool_keeps_an_existing_pin(store, comp, monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("a pinned competition must not touch the portal")

    monkeypatch.setattr(claims.workshop, "list_pools", boom)
    assert claims.ensure_pool(store, comp) == ("POOL1", None)


def test_ensure_pool_provisions_a_dedicated_pool(store, comp_provisioned,
                                                 monkeypatch):
    created = []

    def fake_provision(base, password, slug, spec, **kw):
        created.append((base, password, slug, spec))
        return {"job_id": "j1", "pool_code": "NEWP1"}

    monkeypatch.setattr(claims.workshop, "provision_pool", fake_provision)
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **kw: [])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    code, err = claims.ensure_pool(store, comp_provisioned)
    assert (code, err) == ("NEWP1", None)
    base, password, slug, spec = created[0]
    assert (base, password, slug) == ("http://portal", "pw", "provision-me")
    assert spec["template_vm_id"] == 174
    assert store.get_competition(comp_provisioned.id).workshop_pool_code == "NEWP1"


def test_ensure_pool_reuses_its_own_pool_after_a_restart(store,
                                                         comp_provisioned,
                                                         monkeypatch):
    provisions = []
    monkeypatch.setattr(claims.workshop, "provision_pool",
                        lambda *a, **kw: provisions.append(1))
    monkeypatch.setattr(
        claims.workshop, "list_pools",
        lambda *a, **kw: [_portal_pool("NEWP1", claims.managed_pool_name(comp_provisioned, comp_provisioned.scenario_name))])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    assert claims.ensure_pool(store, comp_provisioned) == ("NEWP1", None)
    assert provisions == []
    assert store.get_competition(comp_provisioned.id).workshop_pool_code == "NEWP1"


def test_ensure_pool_refuses_a_same_name_pool_from_the_wrong_template(
        store, comp_provisioned, monkeypatch):
    monkeypatch.setattr(
        claims.workshop, "list_pools",
        lambda *a, **kw: [_portal_pool("NEWP1", claims.managed_pool_name(comp_provisioned, comp_provisioned.scenario_name),
                                       template=999)])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    code, err = claims.ensure_pool(store, comp_provisioned)
    assert code is None and "clones template 999" in err
    assert store.get_competition(comp_provisioned.id).workshop_pool_code is None


def test_ensure_pool_reports_a_busy_portal_and_retries_later(
        store, comp_provisioned, monkeypatch):
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **kw: [])
    monkeypatch.setattr(claims.time, "sleep", lambda *_: None)

    def boom(*a, **kw):
        raise workshop.WorkshopError("A provision job is already running.")

    monkeypatch.setattr(claims.workshop, "provision_pool", boom)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    code, err = claims.ensure_pool(store, comp_provisioned)
    assert code is None and "already running" in err
    assert store.get_competition(comp_provisioned.id).workshop_pool_code is None


def test_ensure_pool_reports_a_provision_timeout_without_raising(
        store, comp_provisioned, monkeypatch):
    """A queue timeout is a claim error, not an uncaught ProvisionError."""
    monkeypatch.setattr(pools.workshop, "list_pools", lambda *a, **kw: [])

    def timeout(*a, **kw):
        raise pools._pqueue.ProvisionError(
            "the portal did not accept the pool creation in time")

    monkeypatch.setattr(pools._pqueue.DEFAULT_QUEUE, "create", timeout)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")

    code, err = claims.ensure_pool(store, comp_provisioned)

    assert code is None
    assert "did not accept" in err
    assert store.get_competition(comp_provisioned.id).workshop_pool_code is None


def test_ensure_pool_recovers_from_a_busy_portal_by_reusing_the_pool(
        store, comp_provisioned, monkeypatch):
    """A 409 is a queue: once the pool appears, pin it instead of erroring."""
    calls = {"n": 0}

    def pools(*a, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            return []
        return [_portal_pool("NEWP1", claims.managed_pool_name(comp_provisioned, comp_provisioned.scenario_name),
                             template=174)]

    def boom(*a, **kw):
        raise workshop.WorkshopError("A provision job is already running.")

    monkeypatch.setattr(claims.workshop, "list_pools", pools)
    monkeypatch.setattr(claims.workshop, "provision_pool", boom)
    monkeypatch.setattr(claims.time, "sleep", lambda *_: None)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    assert claims.ensure_pool(store, comp_provisioned)[0] is None
    code, err = claims.ensure_pool(store, comp_provisioned)
    assert err is None and code == "NEWP1"
    assert store.get_competition(comp_provisioned.id).workshop_pool_code == \
        "NEWP1"


def test_ensure_pool_needs_a_pool_block(store, comp, monkeypatch):
    store.update_competition(comp.id, workshop_pool_code=None)
    comp = store.get_competition(comp.id)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    code, err = claims.ensure_pool(store, comp)
    assert code is None and "no pool provisioning block" in err


def test_ensure_pool_needs_the_admin_password(store, comp_provisioned,
                                              monkeypatch):
    code, err = claims.ensure_pool(store, comp_provisioned)
    assert code is None and "admin password" in err


def _claim_ok(monkeypatch, **over):
    result = {"open_url": "http://portal/r/u1", "url": "http://guac/raw",
              "uid": "u1", "expires_at": time.time() + 7200}
    result.update(over)
    calls = []

    def fake(*a, **kw):
        calls.append((a, kw))
        return result

    monkeypatch.setattr(claims.workshop, "claim_vm", fake)
    return calls, result


def test_start_stores_the_stable_open_link(store, comp, player, monkeypatch):
    calls, _ = _claim_ok(monkeypatch)
    out = claims.start(store, comp, player, back_url="http://engine/back")
    assert out["ok"] and out["url"] == "http://portal/r/u1"
    fresh = store.get_player(player.player_id)
    assert fresh.claim_url == "http://portal/r/u1"
    assert fresh.claim_uid == "u1"
    assert fresh.claim_ticket is None
    assert fresh.claim_error is None
    kw = calls[0][1]
    assert kw["code"] == player.join_code_plain
    assert kw["secret"] == "s3cret"
    assert kw["back_url"] == "http://engine/back"


def test_start_records_a_portal_failure_for_the_page(store, comp, player,
                                                     monkeypatch):
    def boom(*a, **kw):
        raise workshop.WorkshopError("No VMs available right now.")

    monkeypatch.setattr(claims.workshop, "claim_vm", boom)
    out = claims.start(store, comp, player)
    assert not out["ok"]
    fresh = store.get_player(player.player_id)
    assert "No VMs available" in fresh.claim_error
    assert fresh.claim_attempts == 1
    assert fresh.claim_url is None


def test_start_falls_back_when_the_portal_has_no_prebind_secret(store, comp,
                                                                player,
                                                                monkeypatch):
    calls = []

    def fake(base, pool_code, **kw):
        calls.append(kw)
        if kw.get("secret"):
            raise workshop.WorkshopError(
                "Prebind is disabled: HUITZ_PREBIND_SECRET is not set on the portal.")
        return {"url": "http://guac/raw", "uid": "u9"}

    monkeypatch.setattr(claims.workshop, "claim_vm", fake)
    out = claims.start(store, comp, player)
    assert out["ok"] and out["url"] == "http://guac/raw"
    assert len(calls) == 2 and calls[1].get("secret") is None
    fresh = store.get_player(player.player_id)
    assert fresh.claim_url == "http://guac/raw"
    assert fresh.claim_error is None
    audit = [a for a in store.list_audit() if a.action == "prebind_unavailable"]
    assert audit, "the prebind fallback must leave an audit trail"
    assert audit[0].player_id == player.player_id
    assert audit[0].competition_id == comp.id


def test_start_provisions_a_pool_when_the_competition_has_none(
        store, comp_provisioned, monkeypatch):
    p, _code, err = competition.create_player_with_code(
        store, comp_provisioned, "Ada", b"secret")
    assert err is None
    calls, result = _claim_ok(monkeypatch)
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **kw: [])
    monkeypatch.setattr(claims.workshop, "provision_pool",
                        lambda *a, **kw: {"job_id": "j1", "pool_code": "NEWP1"})
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    out = claims.start(store, comp_provisioned, store.get_player(p.player_id))
    assert out["ok"] and out["url"] == result["open_url"]
    assert calls[0][0][:2] == ("http://portal", "NEWP1")
    assert store.get_competition(comp_provisioned.id).workshop_pool_code == "NEWP1"


def test_start_records_why_no_pool_could_be_provisioned(store, comp, player,
                                                        monkeypatch):
    store.update_competition(comp.id, workshop_pool_code=None)
    comp = store.get_competition(comp.id)

    def boom(*a, **kw):
        raise AssertionError("portal claim must not run without a pool")

    monkeypatch.setattr(claims.workshop, "claim_vm", boom)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    out = claims.start(store, comp, player)
    assert not out["ok"]
    assert "no pool provisioning block" in \
        store.get_player(player.player_id).claim_error


def test_start_stores_a_provisioning_ticket(store, comp, player, monkeypatch):
    monkeypatch.setattr(claims.workshop, "claim_vm",
                        lambda *a, **kw: {"status": "provisioning",
                                          "ticket": "t1"})
    out = claims.start(store, comp, player)
    assert out["ok"] and out["pending"]
    fresh = store.get_player(player.player_id)
    assert fresh.claim_ticket == "t1" and fresh.claim_url is None


def test_poll_is_throttled_but_force_bypasses_it(store, comp, player,
                                                 monkeypatch):
    store.update_player(player.player_id, claim_ticket="t1")
    player = store.get_player(player.player_id)
    calls = []
    state = {"ready": False}

    def fake(base, ticket, **kw):
        calls.append(ticket)
        if state["ready"]:
            return {"status": "ready", "open_url": "http://portal/r/u1",
                    "uid": "u1"}
        return {"status": "provisioning", "stage": "cloning"}

    monkeypatch.setattr(claims.workshop, "poll_ticket", fake)
    now = time.time()
    claims.poll(store, player, now=now)
    assert calls == ["t1"]
    claims.poll(store, store.get_player(player.player_id), now=now + 0.5)
    assert calls == ["t1"]
    state["ready"] = True
    claims.poll(store, store.get_player(player.player_id), now=now + 0.5,
                force=True)
    assert calls == ["t1", "t1"]
    assert store.get_player(player.player_id).claim_url == "http://portal/r/u1"


def test_poll_stops_after_a_terminal_ticket_error(store, comp, player,
                                                  monkeypatch):
    store.update_player(player.player_id, claim_ticket="t1")
    monkeypatch.setattr(claims.workshop, "poll_ticket",
                        lambda *a, **kw: {"status": "error",
                                          "detail": "clone failed"})
    fresh = claims.poll(store, store.get_player(player.player_id), force=True)
    assert fresh.claim_ticket is None
    assert "clone failed" in fresh.claim_error


def test_poll_does_nothing_once_the_box_is_bound(store, comp, player,
                                                 monkeypatch):
    store.update_player(player.player_id, claim_ticket="t1")
    assert store.bind_player_box_atomic(
        player.join_code_hash, "box-1", "key", comp.scenario_name, comp.scenario_version)[0] == "ok"
    monkeypatch.setattr(claims.workshop, "poll_ticket",
                        lambda *a, **kw: (_ for _ in ()).throw(
                            AssertionError("must not poll a bound slot")))
    claims.poll(store, store.get_player(player.player_id), force=True)


def test_fresh_code_is_not_rotated(store, comp, player, monkeypatch):
    _claim_ok(monkeypatch)
    claims.start(store, comp, player)
    monkeypatch.setattr(claims.workshop, "push_prebind",
                        lambda *a, **kw: (_ for _ in ()).throw(
                            AssertionError("must not rotate")))
    fresh = store.get_player(player.player_id)
    assert not claims.rotate_code_if_needed(store, fresh, b"secret")


def test_failed_rotation_keeps_the_code_the_player_may_have(store, comp,
                                                            player,
                                                            monkeypatch):
    _claim_ok(monkeypatch)
    claims.start(store, comp, player)
    store.update_player(player.player_id, join_code_expires_at=time.time() + 5)
    original = store.get_player(player.player_id)

    def boom(*a, **kw):
        raise workshop.WorkshopError("portal unreachable")

    monkeypatch.setattr(claims.workshop, "push_prebind", boom)
    assert not claims.rotate_code_if_needed(store, original, b"secret")
    after = store.get_player(player.player_id)
    assert after.join_code_plain == original.join_code_plain
    assert after.join_code_expires_at == original.join_code_expires_at


def test_near_expiry_code_is_rotated_and_pushed(store, comp, player,
                                                monkeypatch):
    _claim_ok(monkeypatch)
    claims.start(store, comp, player)
    store.update_player(player.player_id, join_code_expires_at=time.time() + 5)
    pushed = []
    monkeypatch.setattr(claims.workshop, "push_prebind",
                        lambda base, uid, code, **kw: pushed.append(
                            (base, uid, code, kw)))
    fresh = store.get_player(player.player_id)
    assert claims.rotate_code_if_needed(store, fresh, b"secret",
                                        back_url="http://engine/back")
    assert len(pushed) == 1
    base, uid, code, kw = pushed[0]
    assert (base, uid) == ("http://portal", "u1")
    assert code != player.join_code_plain
    assert kw["secret"] == "s3cret"
    assert kw["back_url"] == "http://engine/back"
    updated = store.get_player(player.player_id)
    assert updated.join_code_plain == code
    assert updated.join_code_expires_at > time.time() + 1700


def test_portal_without_prebind_keeps_the_fresh_code(store, comp, player,
                                                    monkeypatch):
    """A portal with no /api/prebind still needs the player to see a valid
    code; rotation must not restore an already-expired one or record a
    player-facing error."""
    _claim_ok(monkeypatch)
    claims.start(store, comp, player)
    store.update_player(player.player_id, join_code_expires_at=time.time() + 5,
                        claim_error="could not update the VM's join code: HTTP 404")
    original = store.get_player(player.player_id)

    def no_prebind(*a, **kw):
        exc = workshop.WorkshopError("HTTP 404")
        exc.status = 404
        raise exc

    monkeypatch.setattr(claims.workshop, "push_prebind", no_prebind)
    assert claims.rotate_code_if_needed(store, original, b"secret")
    after = store.get_player(player.player_id)
    assert after.join_code_plain != original.join_code_plain
    assert after.join_code_expires_at > time.time() + 1700
    assert after.claim_error is None


def test_sweep_retries_a_failed_claim_after_backoff(store, comp, player,
                                                    monkeypatch):
    store.update_player(player.player_id, claim_error="portal unreachable",
                        claim_attempts=1,
                        claim_last_attempt_at=time.time() - 999)
    calls, result = _claim_ok(monkeypatch)
    stats = claims.sweep(store, b"secret")
    assert stats["retried"] == 1
    assert calls
    fresh = store.get_player(player.player_id)
    assert fresh.claim_url == result["open_url"]
    assert fresh.claim_error is None


def test_sweep_respects_the_retry_backoff(store, comp, player, monkeypatch):
    store.update_player(player.player_id, claim_error="portal unreachable",
                        claim_attempts=2,
                        claim_last_attempt_at=time.time() - 10)
    monkeypatch.setattr(claims.workshop, "claim_vm",
                        lambda *a, **kw: (_ for _ in ()).throw(
                            AssertionError("too soon")))
    assert claims.sweep(store, b"secret")["retried"] == 0


def test_sweep_refreshes_an_expired_join_code_before_retrying(store, comp,
                                                              player,
                                                              monkeypatch):
    store.update_player(player.player_id, claim_error="portal unreachable",
                        claim_attempts=1,
                        claim_last_attempt_at=time.time() - 999,
                        join_code_expires_at=time.time() - 5)
    calls, _ = _claim_ok(monkeypatch)
    claims.sweep(store, b"secret")
    fresh = store.get_player(player.player_id)
    assert fresh.join_code_plain != player.join_code_plain
    assert fresh.join_code_expires_at > time.time() + 1700
    assert calls[0][1]["code"] == fresh.join_code_plain


def test_sweep_polls_pending_tickets(store, comp, player, monkeypatch):
    store.update_player(player.player_id, claim_ticket="t1")
    polls = []

    def fake(base, ticket, **kw):
        polls.append(ticket)
        return {"status": "ready", "open_url": "http://portal/r/u1", "uid": "u1"}

    monkeypatch.setattr(claims.workshop, "poll_ticket", fake)
    stats = claims.sweep(store, b"secret")
    assert stats["polled"] == 1 and polls == ["t1"]
    assert store.get_player(player.player_id).claim_url == "http://portal/r/u1"


def test_sweep_rotates_an_expiring_code_on_claimed_vms(store, comp, player,
                                                       monkeypatch):
    _claim_ok(monkeypatch)
    claims.start(store, comp, player)
    store.update_player(player.player_id, join_code_expires_at=time.time() + 5)
    pushed = []
    monkeypatch.setattr(claims.workshop, "push_prebind",
                        lambda base, uid, code, **kw: pushed.append(code))
    stats = claims.sweep(store, b"secret")
    assert stats["rotated"] == 1 and len(pushed) == 1


def test_sweep_does_nothing_without_a_portal(store, comp, player, monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_URL")
    monkeypatch.setattr(claims.workshop, "claim_vm",
                        lambda *a, **kw: (_ for _ in ()).throw(
                            AssertionError("no portal")))
    assert claims.sweep(store, b"secret") == {
        "retried": 0, "polled": 0, "rotated": 0, "cleaned": 0,
        "auto_ended": 0, "deferred": 0, "released_boxes": 0,
        "release_errors": 0, "autowarmed": 0}


def test_sweep_skips_bound_and_running_players(store, comp, player,
                                               monkeypatch):
    store.update_player(player.player_id, box_id="box-1", status="running")

    def boom(*a, **kw):
        raise AssertionError("must not touch a bound player")

    monkeypatch.setattr(claims.workshop, "claim_vm", boom)
    monkeypatch.setattr(claims.workshop, "poll_ticket", boom)
    monkeypatch.setattr(claims.workshop, "push_prebind", boom)
    assert claims.sweep(store, b"secret") == {
        "retried": 0, "polled": 0, "rotated": 0, "cleaned": 0,
        "auto_ended": 0, "deferred": 0, "released_boxes": 0,
        "release_errors": 0, "autowarmed": 0}


def _patch_vm_teardown(monkeypatch, vms=None, status="done"):
    """Fake the portal's VM list + destroy job; return the destroyed VMIDs."""
    monkeypatch.setattr(pools.time, "sleep", lambda _seconds: None)
    destroyed = []
    calls = {"n": 0}

    def destroy(_base, _pw, vmids, **kw):
        destroyed.extend(vmids)
        return {"status": status, "vmids": list(vmids), "job_id": "job-1"}

    def listed(*a, **kw):
        calls["n"] += 1
        return list(vms or []) if calls["n"] == 1 else []

    monkeypatch.setattr(claims.workshop, "list_vms", listed)
    monkeypatch.setattr(claims.workshop, "destroy_vms", destroy)
    return destroyed


def test_cleanup_pool_releases_and_deletes_its_own_pool(store,
                                                        comp_provisioned,
                                                        monkeypatch):
    released, deleted = [], []
    p, _code, _err = competition.create_player_with_code(
        store, comp_provisioned, "Ada", b"secret")
    store.update_player(p.player_id, claim_uid="u1")
    monkeypatch.setattr(
        claims.workshop, "list_pools",
        lambda *a, **kw: [_portal_pool("OWNP1", "huitz-ranked-provision-me")])
    monkeypatch.setattr(claims.workshop, "release_vm",
                        lambda base, uid: released.append(uid))
    monkeypatch.setattr(claims.workshop, "delete_pool",
                        lambda base, pw, code, **kw: deleted.append(code))
    _patch_vm_teardown(monkeypatch)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store.update_competition(comp_provisioned.id, workshop_pool_code="OWNP1")
    stats = claims.cleanup_pool(store,
                                store.get_competition(comp_provisioned.id))
    assert stats["released"] == 1 and stats["deleted"] is True
    assert released == ["u1"] and deleted == ["OWNP1"]
    fresh = store.get_competition(comp_provisioned.id)
    assert fresh.workshop_pool_code is None


def test_cleanup_pool_releases_bound_boxes_too(store, comp_provisioned,
                                               monkeypatch):
    released = []
    p, _code, _err = competition.create_player_with_code(
        store, comp_provisioned, "Ada", b"secret")
    store.update_player(p.player_id, claim_uid="u1", box_id="box-1",
                        status="finished")
    monkeypatch.setattr(
        claims.workshop, "list_pools",
        lambda *a, **kw: [_portal_pool("OWNP1", "huitz-ranked-provision-me")])
    monkeypatch.setattr(claims.workshop, "release_vm",
                        lambda base, uid: released.append(uid))
    monkeypatch.setattr(claims.workshop, "delete_pool", lambda *a, **kw: None)
    _patch_vm_teardown(monkeypatch)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store.update_competition(comp_provisioned.id, workshop_pool_code="OWNP1")
    stats = claims.cleanup_pool(store,
                                store.get_competition(comp_provisioned.id))
    assert stats["released"] == 1


def test_cleanup_pool_destroys_pre_provisioned_pool_clones(store,
                                                           comp_provisioned,
                                                           monkeypatch):
    """Unclaimed dispenser clones must not survive the competition."""
    monkeypatch.setattr(
        claims.workshop, "list_pools",
        lambda *a, **kw: [_portal_pool("OWNP1", "huitz-ranked-provision-me")])
    monkeypatch.setattr(claims.workshop, "release_vm", lambda *a, **kw: None)
    monkeypatch.setattr(claims.workshop, "delete_pool", lambda *a, **kw: None)
    destroyed = _patch_vm_teardown(monkeypatch, vms=[
        {"vmid": 101, "student_id": "huitz-ranked-provision-me-1"},
        {"vmid": 102, "student_id": "huitz-ranked-provision-me-2"},
        {"vmid": 999, "student_id": "huitz-ranked-other-pool-1"},
        {"vmid": 1000, "student_id": "saltmarsh-exchange-4"},
    ])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store.update_competition(comp_provisioned.id, workshop_pool_code="OWNP1")
    stats = claims.cleanup_pool(store,
                                store.get_competition(comp_provisioned.id))
    assert destroyed == [101, 102]
    assert stats["destroyed"] == 2 and stats["deleted"] is True


def test_cleanup_pool_leaves_a_pre_existing_shared_pool_alone(store, comp,
                                                              monkeypatch):
    released, deleted = [], []
    monkeypatch.setattr(claims.workshop, "list_pools",
                        lambda *a, **kw: [_portal_pool("POOL1",
                                                       "Chocolate Factory")])
    monkeypatch.setattr(claims.workshop, "release_vm",
                        lambda base, uid: released.append(uid))
    monkeypatch.setattr(claims.workshop, "delete_pool",
                        lambda *a, **kw: deleted.append(1))
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    stats = claims.cleanup_pool(store, comp)
    assert stats["legacy"] is True and stats["deleted"] is False
    assert released == [] and deleted == []
    assert store.get_competition(comp.id).workshop_pool_code is None


def test_cleanup_pool_owns_a_legacy_named_multi_entry_pool(store, monkeypatch):
    """The pre-fix multi-box warm provisioned entry 0 under the LEGACY slug
    name. Its pin stores the per-entry name, so the ownership check must not
    read the portal's legacy name as a foreign pool: teardown has to destroy
    the clones and delete the pool, not orphan both (2026-11-29 live defect)."""
    scenario_mod.save_scenario_record(store, _rubric("ClaimCompPoolB"), {}, [],
                                      _pool_spec(175))
    c = competition.create_competition(
        store, slug="legacy-pool", name="Legacy Pool",
        scenario_name="ClaimCompPool", scenario_version=1, max_players=2,
        duration_s=3600,
        scenarios=[("ClaimCompPool", 1), ("ClaimCompPoolB", 1)])
    store.start_competition(c.id)
    c = store.get_competition(c.id)
    legacy_name = workshop.competition_pool_name(c.slug)
    owned_b = claims.scenario_pool_name(c.slug, "ClaimCompPoolB", True)
    store.pin_competition_pool(c.id, "ClaimCompPool", "LEG1",
                               claims.scenario_pool_name(c.slug,
                                                         "ClaimCompPool", True))
    store.pin_competition_pool(c.id, "ClaimCompPoolB", "LEG2", owned_b)

    monkeypatch.setattr(
        claims.workshop, "list_pools",
        lambda *a, **kw: [_portal_pool("LEG1", legacy_name),
                          _portal_pool("LEG2", owned_b)])
    monkeypatch.setattr(claims.workshop, "release_vm", lambda *a, **kw: None)
    deleted = []
    monkeypatch.setattr(claims.workshop, "delete_pool",
                        lambda base, pw, code, **kw: deleted.append(code))
    vms = [{"vmid": 201, "student_id": legacy_name + "-1"},
           {"vmid": 202, "student_id": legacy_name + "-2"},
           {"vmid": 203, "student_id": owned_b + "-1"}]
    destroyed = []

    def listed(*a, **kw):
        return list(vms)

    def destroy(base, pw, ids):
        destroyed.extend(ids)
        vms[:] = [v for v in vms if v["vmid"] not in ids]
        return {"status": "done"}

    monkeypatch.setattr(claims.workshop, "list_vms", listed)
    monkeypatch.setattr(claims.workshop, "destroy_vms", destroy)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")

    stats = claims.cleanup_pool(store, c)
    assert sorted(destroyed) == [201, 202, 203], destroyed
    assert stats["destroyed"] == 3 and stats["deleted"] is True
    assert stats["legacy"] is False
    assert sorted(deleted) == ["LEG1", "LEG2"]


def test_cleanup_pool_keeps_the_pin_while_the_portal_is_down(store, comp,
                                                             monkeypatch):
    def boom(*a, **kw):
        raise workshop.WorkshopError("down")

    monkeypatch.setattr(claims.workshop, "list_pools", boom)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    assert claims.cleanup_pool(store, comp)["deleted"] is False
    assert store.get_competition(comp.id).workshop_pool_code == "POOL1"


def test_cleanup_pool_without_a_portal_retains_the_pin(store, comp,
                                                      monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_URL")
    stats = claims.cleanup_pool(store, comp)
    assert stats == {"released": 0, "destroyed": 0, "deleted": False,
                     "legacy": False, "pool_missing": False,
                     "destroy_pending": True}
    assert store.get_competition(comp.id).workshop_pool_code == comp.workshop_pool_code


def test_sweep_cleans_up_an_ended_competitions_pool(store, comp, monkeypatch):
    cleaned = []
    monkeypatch.setattr(claims, "cleanup_pool",
                        lambda s, c: cleaned.append(c.id)
                        or {"released": 0, "deleted": True})
    store.end_competition(comp.id)
    stats = claims.sweep(store, b"secret")
    assert stats["cleaned"] == 1 and cleaned == [comp.id]


def test_reclaim_releases_the_old_vm_then_claims_a_new_one(store, comp, player,
                                                           monkeypatch):
    _claim_ok(monkeypatch)
    claims.start(store, comp, player)
    released, claimed = [], []
    monkeypatch.setattr(claims.workshop, "release_vm",
                        lambda base, uid: released.append(uid))
    monkeypatch.setattr(claims.workshop, "claim_vm",
                        lambda *a, **kw: claimed.append(1) or {
                            "open_url": "http://portal/r/u2", "uid": "u2"})
    fresh = store.get_player(player.player_id)
    out = claims.reclaim(store, comp, fresh)
    assert out["ok"] and out["url"] == "http://portal/r/u2"
    assert released == ["u1"]
    assert claimed == [1]
    assert store.get_player(player.player_id).claim_uid == "u2"


def test_reclaim_refuses_a_bound_slot(store, comp, player):
    store.update_player(player.player_id, box_id="box-1")
    fresh = store.get_player(player.player_id)
    assert not claims.reclaim(store, comp, fresh)["ok"]


def test_reclaim_refuses_after_the_competition_ended(store, comp, player,
                                                     monkeypatch):
    monkeypatch.setattr(claims.workshop, "claim_vm",
                        lambda *a, **kw: (_ for _ in ()).throw(
                            AssertionError("must not claim")))
    store.end_competition(comp.id)
    ended = store.get_competition(comp.id)
    out = claims.reclaim(store, ended, player)
    assert not out["ok"] and "no longer live" in out["error"]


def test_describe_never_exposes_the_join_code(store, comp, player):
    info = claims.describe(player)
    assert "join_code" not in info
    assert info["box_bound"] is False


def test_player_csrf_round_trip():
    token = claims.player_csrf(b"secret", "p1")
    assert claims.check_csrf(b"secret", "p1", token)
    assert not claims.check_csrf(b"secret", "p2", token)
    assert not claims.check_csrf(b"secret", "p1", "nope")
    assert not claims.check_csrf(b"secret", "p1", "")


def _warm_row(code, available=0, total=0, in_use=0):
    return {"code": code, "available": available, "total": total,
            "in_use": in_use, "name": "huitz-ranked-x", "count": total,
            "config": {}}


def test_warm_status_is_idle_before_any_job():
    assert claims.warm_status("no-such-competition")["status"] == "idle"


def test_warm_creates_the_pool_at_the_requested_size(store, comp_provisioned,
                                                     monkeypatch):
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **kw: [])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.time, "sleep", lambda _s: None)
    sent = {}

    def fake_provision(base, password, slug, spec, **kwargs):
        sent.update(spec)
        return {"pool_code": "WARM1"}

    rows = [_warm_row("WARM1", 0, 0), _warm_row("WARM1", 5, 5)]
    monkeypatch.setattr(claims.workshop, "provision_pool", fake_provision)
    monkeypatch.setattr(claims.workshop, "pool_snapshot",
                        lambda *a, **kw: rows.pop(0) if rows else _warm_row("WARM1", 5, 5))

    out = claims.warm_boxes(store, comp_provisioned, 5, wait_s=30)
    assert out["status"] == "ready", out
    assert out["available"] == 5 and out["total"] == 5
    assert sent["vm_count"] == 5
    assert store.get_competition(comp_provisioned.id).workshop_pool_code == "WARM1"


def test_warm_tops_up_an_existing_pool(store, comp, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.time, "sleep", lambda _s: None)
    calls = []
    state = {"available": 0, "total": 2}

    def fake_more(base, password, code, count):
        calls.append((code, count))
        state["available"] += count
        state["total"] += count
        return {"job_id": "j1"}

    monkeypatch.setattr(claims.workshop, "provision_more", fake_more)
    monkeypatch.setattr(
        claims.workshop, "pool_snapshot",
        lambda *a, **kw: _warm_row("POOL1", state["available"], state["total"]))

    out = claims.warm_boxes(store, comp, 4, wait_s=30)
    assert out["status"] == "ready", out
    assert calls == [("POOL1", 4)]
    assert (out["available"], out["total"]) == (4, 6)


def test_warm_adds_to_what_the_pool_already_has(store, comp, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.time, "sleep", lambda _s: None)
    calls = []
    state = {"available": 3, "total": 3}

    def fake_more(base, password, code, count):
        calls.append((code, count))
        state["available"] += count
        state["total"] += count
        return {"job_id": "j3"}

    monkeypatch.setattr(claims.workshop, "provision_more", fake_more)
    monkeypatch.setattr(
        claims.workshop, "pool_snapshot",
        lambda *a, **kw: _warm_row("POOL1", state["available"], state["total"]))

    out = claims.warm_boxes(store, comp, 2, wait_s=30)
    assert out["status"] == "ready", out
    assert calls == [("POOL1", 2)]
    assert (out["available"], out["total"]) == (5, 5)
    assert out["target"] == 5


def test_warm_tolerates_a_busy_portal_job_then_retries(store, comp, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.time, "sleep", lambda _s: None)
    calls = []
    state = {"available": 0, "total": 2, "busy": 1}

    def fake_more(base, password, code, count):
        calls.append(count)
        if state["busy"]:
            state["busy"] -= 1
            raise workshop.WorkshopError("A provision job is already running.")
        state["available"] += count
        state["total"] += count
        return {"job_id": "j2"}

    monkeypatch.setattr(claims.workshop, "provision_more", fake_more)
    monkeypatch.setattr(
        claims.workshop, "pool_snapshot",
        lambda *a, **kw: _warm_row("POOL1", state["available"], state["total"]))
    ticks = iter([0, 0, 10, 20, 30, 40, 50, 60])
    monkeypatch.setattr(claims.time, "time", lambda: next(ticks, 60))

    out = claims.warm_boxes(store, comp, 4, wait_s=200)
    assert out["status"] == "ready", out
    assert len(calls) == 2


def test_warm_reports_a_portal_failure(store, comp_provisioned, monkeypatch):
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **kw: [])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.workshop, "provision_pool",
                        lambda *a, **kw: (_ for _ in ()).throw(
                            workshop.WorkshopError("portal down")))
    out = claims.warm_boxes(store, comp_provisioned, 2, wait_s=1)
    assert out["status"] == "error" and "portal down" in out["error"]


def test_warm_rejects_a_bad_count(store, comp):
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
        for bad in (0, -1, claims.WARM_MAX + 1, "x"):
            out = claims.warm_boxes(store, comp, bad, wait_s=1)
            assert out["status"] == "error", bad
            assert claims.start_warm(store, comp, bad)["status"] == "error"
    finally:
        monkeypatch.undo()


def test_warm_needs_the_admin_password(store, comp, monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", raising=False)
    out = claims.warm_boxes(store, comp, 2, wait_s=1)
    assert out["status"] == "error" and "admin password" in out["error"]


def test_warm_multi_lineup_warms_every_entry_under_its_own_name(
        store, monkeypatch):
    """A lineup's pre-deploy must warm EVERY entry, each under its own portal
    name -- not the legacy single-pool name for entry 0 and nothing for the
    rest (the 2026-11-29 live defect)."""
    import threading
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **kw: [])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.time, "sleep", lambda _s: None)
    scenario_mod.save_scenario_record(store, _rubric("ClaimCompPoolB"), {}, [],
                                      _pool_spec(175))
    c = competition.create_competition(
        store, slug="multi-warm", name="Multi Warm",
        scenario_name="ClaimCompPool", scenario_version=1, max_players=4,
        duration_s=3600,
        scenarios=[("ClaimCompPool", 1), ("ClaimCompPoolB", 1)])
    store.start_competition(c.id)
    c = store.get_competition(c.id)

    lock = threading.Lock()
    provisions = []
    available = {}

    def fake_provision(base, password, slug, spec, pool_name=None):
        with lock:
            code = f"W{len(provisions) + 1}"
            provisions.append({"code": code, "name": pool_name})
            available[code] = 4
        return {"pool_code": code}

    def fake_snapshot(base, password, code, **kwargs):
        return _warm_row(code, available.get(code, 0), available.get(code, 0))

    monkeypatch.setattr(claims.workshop, "provision_pool", fake_provision)
    monkeypatch.setattr(claims.workshop, "pool_snapshot", fake_snapshot)

    out = claims.warm_boxes(store, c, 4, wait_s=30)
    assert out["status"] == "ready", out
    names = sorted(p["name"] for p in provisions)
    assert names == sorted(claims.managed_pool_name(c, name)
                           for name in ("ClaimCompPool", "ClaimCompPoolB")), provisions
    for scenario in ("ClaimCompPool", "ClaimCompPoolB"):
        row = store.get_competition_pool(c.id, scenario)
        assert row is not None and row[0], (scenario, row)
        assert row[1] == claims.managed_pool_name(c, scenario)
    assert out["available"] == 8 and out["target"] == 8, out
    assert len(out["pools"]) == 2 and all(
        p["available"] == 4 for p in out["pools"]), out


def test_predeploy_blocker_names_a_missing_portal(store, comp, monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_URL", raising=False)
    reason = claims.predeploy_blocker(store, comp)
    assert reason and "HUITZILOPOCHTLI_WORKSHOP_URL" in reason


def test_predeploy_blocker_names_the_missing_admin_password(store, comp,
                                                            monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD",
                       raising=False)
    reason = claims.predeploy_blocker(store, comp)
    assert reason and "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD" in reason


def test_predeploy_blocker_explains_a_scenario_with_no_pool_block(
        store, comp, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store.update_competition(comp.id, workshop_pool_code=None)
    c = store.get_competition(comp.id)
    reason = claims.predeploy_blocker(store, c, pool={"status": "unpinned"})
    assert reason and "No pool to pre-deploy from" in reason
    assert "pool:" in reason
    assert claims.predeploy_blocker(store, c, check_pin=False) == reason


def test_predeploy_blocker_accepts_a_live_pool(store, comp, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    pool = {"status": "ok", "available": 2, "total": 2}
    monkeypatch.setattr(pools, "live_pool_status", lambda *_args: pool)
    monkeypatch.setattr(pools, "_pin_is_alive", lambda *_args: True)
    assert claims.predeploy_blocker(store, comp) is None
    assert claims.predeploy_blocker(store, comp, pool=pool) is None
    assert claims.predeploy_blocker(store, comp, check_pin=False) is None


def test_predeploy_blocker_passes_a_dead_pin_the_scenario_can_replace(
        store, comp_provisioned, monkeypatch):
    """A pin the portal lost is a notice, not a dead end: the scenario clones."""
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store.update_competition(comp_provisioned.id, workshop_pool_code="GONE1")
    c = store.get_competition(comp_provisioned.id)
    monkeypatch.setattr("engine.pools._pin_is_alive", lambda *a, **kw: False)
    assert claims.predeploy_blocker(store, c) is None
    assert claims.predeploy_blocker(store, c, pool={"status": "unpinned"}) is None


def test_start_gate_passes_a_portal_less_engine(store, comp, monkeypatch):
    """The start gate never demands a portal: dev engines and the test tier start portal-less
    exactly as they did before the gate existed. (The gate briefly reused the pre-deploy
    card's blockers, which refused every start with the portal error;"""
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_URL", raising=False)
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD",
                       raising=False)
    assert claims.start_template_blocker(store, comp) is None
    assert claims.predeploy_blocker(store, comp) == claims.PORTAL_MISSING


def test_start_gate_refuses_a_pinned_pool_on_the_wrong_template(
        store, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    c = competition.create_competition(
        store, slug="gate-me", name="Gate Me", scenario_name="ClaimCompPool",
        scenario_version=1, max_players=8, duration_s=3600,
        workshop_pool_code="WRONG1")
    snapshot = {"status": "ok", "available": 2, "total": 2,
                "templates": {"WRONG1": 999}}
    monkeypatch.setattr("engine.pools.live_pool_status", lambda comp, store=None:
                        dict(snapshot))
    reason = claims.start_template_blocker(store, c)
    assert reason and "WRONG1 clones template 999" in reason
    assert "ClaimCompPool's 174" in reason

    snapshot["templates"] = {"WRONG1": 174}
    assert claims.start_template_blocker(store, c) is None
    monkeypatch.setattr("engine.pools.live_pool_status",
                        lambda comp, store=None: {"status": "unpinned"})
    assert claims.start_template_blocker(store, c) is None


def test_start_warm_refuses_a_click_that_cannot_work(store, comp, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store.update_competition(comp.id, workshop_pool_code=None)
    c = store.get_competition(comp.id)
    threads = []
    monkeypatch.setattr(claims.threading, "Thread",
                        lambda **kw: threads.append(kw))
    out = claims.start_warm(store, c, 4)
    assert out["status"] == "error" and out["blocked"] is True
    assert "No pool to pre-deploy from" in out["error"]
    assert threads == []
    assert claims.warm_status(c.id)["status"] == "idle"
    audits = [a for a in store.list_audit() if a.action == "competition_warm_blocked"]
    assert audits and audits[0].competition_id == c.id


def test_warm_replaces_a_pinned_pool_the_portal_lost(store, comp_provisioned,
                                                     monkeypatch):
    """Pre-deploy recovers a dead pin the way a first claim does."""
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **kw: [])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.time, "sleep", lambda _s: None)
    store.update_competition(comp_provisioned.id, workshop_pool_code="GONE1")
    c = store.get_competition(comp_provisioned.id)
    monkeypatch.setattr("engine.pools._pin_is_alive", lambda *a, **kw: False)
    sent = {}

    def fake_provision(base, password, slug, spec, **kwargs):
        sent.update(spec)
        return {"pool_code": "FRESH1"}

    rows = [_warm_row("FRESH1", 0, 0), _warm_row("FRESH1", 3, 3)]
    monkeypatch.setattr(claims.workshop, "provision_pool", fake_provision)
    monkeypatch.setattr(
        claims.workshop, "pool_snapshot",
        lambda _b, _p, code, **kw: None if code == "GONE1"
        else rows.pop(0) if rows else _warm_row("FRESH1", 3, 3))
    out = claims.warm_boxes(store, c, 3, wait_s=30)
    assert out["status"] == "ready", out
    assert out["pool_code"] == "FRESH1"
    assert sent["template_vm_id"] == 174 and sent["vm_count"] == 3
    assert store.get_competition(c.id).workshop_pool_code == "FRESH1"
    actions = [a.action for a in store.list_audit()]
    assert "competition_pool_stale" in actions


def test_ensure_pool_replaces_a_pin_the_portal_lost(store, comp_provisioned,
                                                    monkeypatch):
    """A deleted portal pool must not pin every later claim to 'Unknown code.'"""
    store.update_competition(comp_provisioned.id,
                             workshop_pool_code="STALE1")
    comp = store.get_competition(comp_provisioned.id)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr("engine.pools._pin_is_alive", lambda *a, **kw: False)
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **kw: [])
    monkeypatch.setattr(claims.workshop, "provision_pool",
                        lambda *a, **kw: {"pool_code": "FRESH1"})
    code, err = claims.ensure_pool(store, comp)
    assert (code, err) == ("FRESH1", None)
    assert store.get_competition(comp.id).workshop_pool_code == "FRESH1"


def test_provision_pool_prefers_the_code_its_own_post_created(monkeypatch):
    calls = {"n": 0}
    old = _portal_pool("OLD1", "huitz-ranked-x")
    new = _portal_pool("NEW1", "huitz-ranked-x")

    def fake_list(*a, **kw):
        calls["n"] += 1
        return [old] if calls["n"] == 1 else [old, new]

    monkeypatch.setattr(workshop, "list_pools", fake_list)
    monkeypatch.setattr(workshop, "_call",
                        lambda *a, **kw: {"job_id": "j1"})
    out = workshop.provision_pool("http://portal", "pw", "x", _pool_spec())
    assert out["pool_code"] == "NEW1"


def test_cleanup_pool_clears_a_pin_whose_pool_is_already_gone(store, comp,
                                                              monkeypatch):
    """A 404 pin must not leave the sweeper retrying cleanup forever."""
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **kw: [])
    _patch_vm_teardown(monkeypatch)
    stats = claims.cleanup_pool(store, comp)
    assert stats["pool_missing"] is True and stats["deleted"] is False
    assert store.get_competition(comp.id).workshop_pool_code is None


def test_cleanup_pool_sweeps_vms_when_the_config_is_already_gone(store, comp,
                                                                monkeypatch):
    """The leak this round: config gone, clones still alive."""
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.workshop, "list_pools", lambda *a, **kw: [])
    destroyed = _patch_vm_teardown(monkeypatch, vms=[
        {"vmid": 201, "student_id": "huitz-ranked-claim-comp-1"},
        {"vmid": 202, "student_id": "huitz-ranked-claim-comp-2"},
        {"vmid": 999, "student_id": "huitz-ranked-other-1"},
    ])
    stats = claims.cleanup_pool(store, comp)
    assert destroyed == [201, 202]
    assert stats["pool_missing"] is True and stats["destroyed"] == 2
    assert store.get_competition(comp.id).workshop_pool_code is None


def test_cleanup_pool_keeps_the_pin_while_destroy_is_pending(store, comp,
                                                             monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(
        claims.workshop, "list_pools",
        lambda *a, **kw: [{"code": comp.workshop_pool_code,
                           "name": "huitz-ranked-claim-comp", "count": 1}])
    monkeypatch.setattr(claims.workshop, "release_vm", lambda *a, **kw: None)
    _patch_vm_teardown(monkeypatch,
                       vms=[{"vmid": 301,
                             "student_id": "huitz-ranked-claim-comp-1"}],
                       status="running")
    stats = claims.cleanup_pool(store, comp)
    assert stats["destroy_pending"] is True
    assert store.get_competition(comp.id).workshop_pool_code == \
        comp.workshop_pool_code


def test_destroy_vms_reports_busy_to_get_a_fresh_listing(monkeypatch):
    calls = []

    def fake_call(base, method, path, body, timeout, **kw):
        calls.append(path)
        raise workshop.WorkshopError("A destroy job is already running.")

    monkeypatch.setattr(workshop, "_call", fake_call)
    with pytest.raises(workshop.WorkshopError, match="already running"):
        workshop.destroy_vms("http://portal", "pw", [1, 2])
    assert calls == ["/api/admin/destroy"]



def _live(store, slug, name, scenario="ClaimCompPool", auto_end=False):
    c = competition.create_competition(
        store, slug=slug, name=name, scenario_name=scenario,
        scenario_version=1, max_players=8, duration_s=3600, auto_end=auto_end)
    store.start_competition(c.id)
    return store.get_competition(c.id)


def test_cleanup_pool_never_destroys_a_sibling_slug_pool(store, monkeypatch):
    """Ending ``demo`` must not destroy ``demo-2``'s clones."""
    comp = _live(store, "demo", "Demo")
    store.update_competition(comp.id, workshop_pool_code="PA",
                             workshop_pool_name="huitz-ranked-demo")
    monkeypatch.setattr(claims.workshop, "list_pools",
                        lambda *a, **kw: [
                            _portal_pool("PA", "huitz-ranked-demo"),
                            _portal_pool("PB", "huitz-ranked-demo-2")])
    monkeypatch.setattr(claims.workshop, "release_vm", lambda *a, **kw: None)
    deleted = []
    monkeypatch.setattr(claims.workshop, "delete_pool",
                        lambda base, pw, code, **kw: deleted.append(code))
    destroyed = _patch_vm_teardown(monkeypatch, vms=[
        {"vmid": 301, "pool": "PA", "student_id": "huitz-ranked-demo-1"},
        {"vmid": 302, "pool": "PB", "student_id": "huitz-ranked-demo-2-1"},
        {"vmid": 303, "pool": "PB", "student_id": "huitz-ranked-demo-2-2"},
    ])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    stats = claims.cleanup_pool(store, store.get_competition(comp.id))
    assert destroyed == [301]
    assert stats["destroyed"] == 1 and deleted == ["PA"]


def test_cleanup_pool_trusts_the_stored_pool_name(store, monkeypatch):
    """A renamed pool is still ours: ownership follows the stored name."""
    comp = _live(store, "renamed", "Renamed")
    store.update_competition(comp.id, workshop_pool_code="PX",
                             workshop_pool_name="huitz-ranked-renamed-v2")
    monkeypatch.setattr(claims.workshop, "list_pools",
                        lambda *a, **kw: [
                            _portal_pool("PX", "huitz-ranked-renamed-v2")])
    monkeypatch.setattr(claims.workshop, "release_vm", lambda *a, **kw: None)
    deleted = []
    monkeypatch.setattr(claims.workshop, "delete_pool",
                        lambda base, pw, code, **kw: deleted.append(code))
    _patch_vm_teardown(monkeypatch, vms=[
        {"vmid": 401, "pool": "PX",
         "student_id": "huitz-ranked-renamed-v2-1"},
    ])
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    stats = claims.cleanup_pool(store, store.get_competition(comp.id))
    assert stats["legacy"] is False
    assert stats["destroyed"] == 1 and deleted == ["PX"]


def test_pool_locks_are_per_competition():
    assert claims._pool_lock("a") is claims._pool_lock("a")
    assert claims._pool_lock("a") is not claims._pool_lock("b")


def test_warm_gate_is_sized_by_env(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_MAX_WARM_JOBS", "2")
    monkeypatch.setattr(claims, "_WARM_GATE", None)
    gate = claims._warm_gate()
    assert gate.acquire(blocking=False)
    assert gate.acquire(blocking=False)
    assert not gate.acquire(blocking=False)
    gate.release()
    gate.release()


def test_max_warm_jobs_tolerates_garbage(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_MAX_WARM_JOBS", "nope")
    assert claims.max_warm_jobs() == claims.MAX_WARM_JOBS_DEFAULT
    monkeypatch.setenv("HUITZILOPOCHTLI_MAX_WARM_JOBS", "0")
    assert claims.max_warm_jobs() == 1


def test_finished_warm_jobs_are_pruned(monkeypatch):
    jobs = {
        "old": {"status": "ready", "finished_at": 1.0},
        "new": {"status": "ready", "finished_at": time.time()},
        "live": {"status": "queued", "started_at": 1.0},
    }
    monkeypatch.setattr("engine.warmer._WARM_JOBS", jobs)
    claims._prune_warm_jobs_locked()
    assert "old" not in jobs
    assert "new" in jobs and "live" in jobs


def test_sweep_isolates_one_failing_competition(store, monkeypatch):
    _live(store, "bad", "Bad")
    _live(store, "good", "Good")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal")
    monkeypatch.setattr(claims, "_SWEEP_BACKOFF", {})
    seen = []

    def fake(store_arg, comp, secret, now, stats):
        seen.append(comp.slug)
        if comp.slug == "bad":
            raise RuntimeError("portal meltdown")

    monkeypatch.setattr(claims, "_sweep_one", fake)
    out = claims.sweep(store, b"secret")
    assert set(seen) == {"bad", "good"}
    assert out["deferred"] == 0
    seen.clear()
    out2 = claims.sweep(store, b"secret")
    assert seen == ["good"] and out2["deferred"] == 1


def test_sweep_auto_ends_and_releases_when_opted_in(store, monkeypatch):
    comp = _live(store, "auto", "Auto", auto_end=True)
    player, _code, _err = competition.create_player_with_code(
        store, comp, "Ada", b"secret")
    store.update_player(player.player_id, status="finished",
                        finished_at=time.time() - 100)
    store.set_join_open(comp.id, False)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal")
    monkeypatch.setenv("HUITZILOPOCHTLI_AUTO_END_GRACE_S", "0")
    monkeypatch.setenv("HUITZILOPOCHTLI_POST_RUN_GRACE_S", "0")
    monkeypatch.setattr(claims, "_SWEEP_BACKOFF", {})
    cleaned = []
    monkeypatch.setattr(claims, "cleanup_pool",
                        lambda s, c: cleaned.append(c.slug) or {})
    out = claims.sweep(store, b"secret")
    assert out["auto_ended"] == 1
    assert store.get_competition(comp.id).status == "ended"
    assert cleaned == ["auto"]


def test_auto_end_does_not_fire_while_joins_are_open(store, monkeypatch):
    comp = _live(store, "open", "Open", auto_end=True)
    player, _code, _err = competition.create_player_with_code(
        store, comp, "Ada", b"secret")
    store.update_player(player.player_id, status="finished",
                        finished_at=time.time() - 100)
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal")
    monkeypatch.setenv("HUITZILOPOCHTLI_AUTO_END_GRACE_S", "0")
    monkeypatch.setattr(claims, "_SWEEP_BACKOFF", {})
    cleaned = []
    monkeypatch.setattr(claims, "cleanup_pool",
                        lambda s, c: cleaned.append(c.slug) or {})
    claims.sweep(store, b"secret")
    assert store.get_competition(comp.id).status == "live"
    assert cleaned == []


def _bound_player(store, comp, name, *, ends_at, claim_expires_at):
    """A box-bound, VM-claimed running player with a portal reclaim clock."""
    player, _code, _err = competition.create_player_with_code(
        store, comp, name, b"secret")
    store.update_player(player.player_id, box_id=f"box-{name}",
                        status="running", ends_at=ends_at,
                        claim_url=f"http://portal.example/r/{name.lower()}",
                        claim_uid=f"u-{name.lower()}",
                        claim_expires_at=claim_expires_at)
    return store.get_player(player.player_id)


def test_extend_pool_expiry_no_temporary_pin_or_portal(store, comp,
                                                       monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD",
                       raising=False)
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_URL", raising=False)
    out = claims.extend_pool_expiry(store, comp, 900)
    assert out == {"bumped": False,
                   "reason": "portal not configured or no pinned pool"}


def test_extend_pool_expiry_sleeps_while_the_portal_has_headroom(
        store, comp, portal_env, monkeypatch):
    calls = []

    def boom(*a, **kw):
        calls.append(a)
        raise AssertionError("portal must not be touched while there is slack")

    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.workshop, "list_vms", boom)
    _bound_player(store, comp, "Ada", ends_at=time.time() + 3600,
                  claim_expires_at=time.time() + 4 * 3600)
    out = claims.extend_pool_expiry(store, comp, 900)
    assert out == {"bumped": False,
                   "reason": "portal reclaim clocks have headroom"}
    assert calls == []


def test_extend_pool_expiry_bumps_the_pool_when_the_run_catches_up(
        store, comp, portal_env, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(claims.workshop, "list_vms",
                        lambda *a, **kw: [
                            {"vmid": 201, "student_id": "huitz-ranked-claim-comp-1"},
                            {"vmid": 202, "student_id": "huitz-ranked-claim-comp-2"},
                            {"vmid": 999, "student_id": "huitz-ranked-other-1"}])
    bumped = []

    def extend(_base, _pw, vmids, hours, **kw):
        bumped.append((list(vmids), hours))
        return [{"vmid": v, "ok": True} for v in vmids]

    monkeypatch.setattr(claims.workshop, "extend_vms", extend)
    _bound_player(store, comp, "Ada", ends_at=time.time() + 900,
                  claim_expires_at=time.time() + 1800)
    _bound_player(store, comp, "Grace", ends_at=time.time() + 1800 + 400,
                  claim_expires_at=time.time() + 1800)
    out = claims.extend_pool_expiry(store, comp, 900)
    assert out["bumped"] is True and out["hours"] == 1
    assert bumped == [([201, 202], 1)]  # only this pool's clones, not 999


def test_extend_pool_expiry_reports_a_missing_vm_listing(store, comp,
                                                         portal_env,
                                                         monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(pools.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(claims.workshop, "list_vms", lambda *a, **kw: [])
    _bound_player(store, comp, "Ada", ends_at=time.time() + 900,
                  claim_expires_at=time.time() + 1000)
    out = claims.extend_pool_expiry(store, comp, 900)
    assert out["bumped"] is False
    assert out["reason"] == "no portal VMs found for the pool"
    assert out["needed_by"] == ["Ada"]
