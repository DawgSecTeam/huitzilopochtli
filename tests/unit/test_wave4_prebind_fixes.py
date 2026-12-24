"""Regressions for the wave-4 prebind 502-then-403 join bug (branch
fix/wave1-bug-hunt).

The incident: the portal's guest-exec window expired while the box's join
POST had already succeeded engine-side; the portal reported joined:False,
the engine 502'd the console open, and the retry re-presented the spent
one-time code, which the engine rejected with 403 -- so the player could
never open a box that was already bound.

Covers:
- fix C (engine/competition.py handle_join + engine/store_players.py
  get_bound_box_player): an idempotent re-join -- a join request whose box
  identity is ALREADY bound gets the original success payload instead of
  403, while spent/unknown codes from any identity that is not bound still
  fail, preserving single-use semantics for new binds.
- fix D (engine/routes/public.py _handle_console_open): console-open opens
  the console when the target box is already bound engine-side even if the
  portal reports joined:False (warning audit instead of a 502).
- fix A (engine/workshop.py OPEN_TOTAL_WAIT_S): the engine's console-open
  budget covers the portal's worst-case open job with headroom.
"""
import base64
import json
import time

import pytest

from common import canon
from common.crypto import signing
from common.schema import SCHEMA_VERSION
from common.version import AGENT_VERSION
from engine import competition, pools, workshop
from engine import scenario as scenario_mod
from engine.routes import public as public_routes
from engine.store import Store

SCENARIO = "PrebindComp"


def _rubric():
    return {"schema_version": SCHEMA_VERSION, "scenario_name": SCENARIO,
            "scenario_version": 1, "entries": []}


@pytest.fixture()
def store(tmp_path):
    value = Store(str(tmp_path / "engine.db"))
    scenario_mod.save_scenario_record(value, _rubric(), {}, [])
    return value


def _comp(store):
    comp = competition.create_competition(
        store, slug="prebind-comp", name="Prebind Comp",
        scenario_name=SCENARIO, scenario_version=1,
        max_players=4, duration_s=3600, workshop_pool_code=None)
    store.start_competition(comp.id)
    return store.get_competition(comp.id)


def _join_body(code, box_id, pub):
    return {
        "join_code": code, "box_id": box_id,
        "public_key": base64.b64encode(pub).decode("ascii"),
        "agent_version": AGENT_VERSION, "scenario_name": SCENARIO,
        "scenario_version": 1,
    }


def _bind(store, comp, name="Ada", box_id="box-ada"):
    """Create a seat and bind a fresh box identity to it; returns the
    (player, code, body, sig) of the successful first join."""
    player, code, err = competition.create_player_with_code(
        store, comp, name, b"secret")
    assert err is None
    priv, pub = signing.keypair()
    body = _join_body(code, box_id, pub)
    sig = signing.sign(priv, canon.canonicalize(body))
    status, payload = competition.handle_join(store, body, sig, b"secret")
    assert status == 200, payload
    return player, code, body, sig, payload


# --- fix C: idempotent re-join -------------------------------------------


def test_spent_code_retry_from_the_bound_identity_succeeds(store):
    """The portal re-runs the join command after its guest-exec window
    expires; the agent reuses its identity and presents the same -- now
    spent -- code. The engine must answer with the original success payload
    instead of 403 invalid join code."""
    comp = _comp(store)
    player, _code, body, sig, payload = _bind(store, comp)
    # The first bind spent the code: nothing looks up by its hash anymore.
    assert store.get_player(player.player_id).join_code_hash is None
    started_at = store.get_player(player.player_id).started_at

    status, payload2 = competition.handle_join(store, body, sig, b"secret")
    assert status == 200, payload2
    assert payload2["ok"] is True
    assert payload2["player_id"] == payload["player_id"]
    assert payload2["player_name"] == payload["player_name"] == "Ada"
    assert payload2["competition_slug"] == comp.slug
    assert payload2["competition_name"] == comp.name
    assert payload2["checkin_interval_s"] == payload["checkin_interval_s"]
    assert payload2["run_ends_at"] == payload["run_ends_at"]
    # The re-join changed no state: same binding, same run clock, and the
    # audit trail marks it as a re-join rather than a fresh bind.
    after = store.get_player(player.player_id)
    assert after.box_id == "box-ada"
    assert after.started_at == started_at
    rejoins = [a for a in store.list_audit()
               if a.action == "join" and '"rejoin": true' in (a.details_json or "")]
    assert len(rejoins) == 1
    assert rejoins[0].player_id == player.player_id


def test_spent_code_from_an_unbound_identity_still_fails(store):
    """Security: single-use semantics for NEW binds are preserved -- a spent
    code presented by an identity that is not already bound is still
    rejected, and no box row is created for it."""
    comp = _comp(store)
    _player, code, _body, _sig, _payload = _bind(store, comp)

    priv2, pub2 = signing.keypair()
    body2 = _join_body(code, "box-mallory", pub2)
    sig2 = signing.sign(priv2, canon.canonicalize(body2))
    status, payload = competition.handle_join(store, body2, sig2, b"secret")
    assert status == 403
    assert payload == {"error": "invalid join code"}
    assert store.get_box("box-mallory") is None


def test_spent_code_with_the_bound_box_id_but_a_foreign_key_fails(store):
    """Security: knowing a bound box's box_id is not enough -- the presented
    public key must be the one bound at first join."""
    comp = _comp(store)
    _player, code, _body, _sig, _payload = _bind(store, comp)

    priv2, pub2 = signing.keypair()
    body2 = _join_body(code, "box-ada", pub2)  # same box_id, attacker's key
    sig2 = signing.sign(priv2, canon.canonicalize(body2))
    status, payload = competition.handle_join(store, body2, sig2, b"secret")
    assert status == 403
    assert payload == {"error": "invalid join code"}


def test_rejoin_with_a_bad_signature_fails(store):
    """Security: the re-join path still verifies the Ed25519 signature, so
    possession of the bound identity's private key is required; a bad
    signature answers exactly like an unknown code (no oracle)."""
    comp = _comp(store)
    _player, _code, body, _sig, _payload = _bind(store, comp)

    priv2, _pub2 = signing.keypair()
    bad_sig = signing.sign(priv2, canon.canonicalize(body))
    status, payload = competition.handle_join(store, body, bad_sig, b"secret")
    assert status == 403
    assert payload == {"error": "invalid join code"}


def test_rejoin_after_a_release_fails_closed(store):
    """A released binding is no longer live: the re-join fast path only
    applies while the binding is current (player_boxes.unbound_at NULL)."""
    comp = _comp(store)
    player, _code, body, sig, _payload = _bind(store, comp)
    store.release_player_box(player.player_id)

    status, payload = competition.handle_join(store, body, sig, b"secret")
    assert status == 403
    assert payload == {"error": "invalid join code"}


def test_rejoin_with_a_scenario_mismatch_fails_closed(store):
    """The presented scenario must match the one the box bound with."""
    comp = _comp(store)
    _player, _code, body, sig, _payload = _bind(store, comp)
    mismatched = dict(body, scenario_version=2)
    status, payload = competition.handle_join(
        store, mismatched, sig, b"secret")
    assert status == 403
    assert payload == {"error": "invalid join code"}


# --- fix D: console-open gating -------------------------------------------


class _ConsoleOpenHandler(public_routes.PublicRoutesMixin):
    """Minimal public handler for console-open regressions (mirrors the
    harness in tests/unit/test_redteam_claims_regressions.py)."""

    def __init__(self, store, player_id):
        self.store = store
        self.player_id = player_id
        self.server_secret = b"secret"
        self.client_address = ("127.0.0.1", 12345)
        self.headers = {}
        self.responses = []

    def _admin_actor(self):
        return False, None, None, None

    def _verified_player_id(self):
        return self.player_id

    def _rate_limited(self, _action):
        return False

    def _public_base(self):
        return "https://engine.example"

    def _send_json(self, status, payload):
        self.responses.append(("json", status, payload))

    def _send_html(self, status, body):
        self.responses.append(("html", status, body))

    def _redirect(self, location, **_kwargs):
        self.responses.append(("redirect", 302, location))


def _patch_portal(monkeypatch, result):
    monkeypatch.setattr(pools, "config",
                        lambda: ("https://portal.example", "secret"))
    monkeypatch.setattr(workshop, "open_vm", lambda *a, **kw: result)


def test_console_open_with_a_bound_box_opens_despite_joined_false(
        store, monkeypatch):
    """Fix D: the portal's joined flag only describes its own guest-exec
    window -- the join POST can succeed engine-side while the portal is
    still waiting. A box that already bound has joined by definition, so
    console-open opens the console with a warning audit instead of a 502."""
    comp = _comp(store)
    player, _code, _body, _sig, _payload = _bind(store, comp)
    # The portal reservation lives on the run slot the bind created.
    slot = store.get_run_slot(player.player_id, SCENARIO)
    assert slot is not None and slot.box_id == "box-ada"
    store.update_run_slot(slot.slot_id,
                          claim_url="https://portal.example/r/current",
                          claim_uid="current-vm",
                          claim_expires_at=time.time() + 600)
    _patch_portal(monkeypatch, {
        "url": "https://portal.example/r/current", "joined": False,
        "detail": "automatic join failed: command did not finish within 240.0s"})

    handler = _ConsoleOpenHandler(store, player.player_id)
    handler._handle_console_open(player.player_id, "")
    assert handler.responses == [
        ("redirect", 302, "https://portal.example/r/current")]
    actions = [a.action for a in store.list_audit()]
    assert "prebind_join_unconfirmed" in actions
    assert "prebind_join_failed" not in actions
    warning = [a for a in store.list_audit()
               if a.action == "prebind_join_unconfirmed"][0]
    assert warning.player_id == player.player_id
    details = json.loads(warning.details_json)
    assert details["bound"] is True and details["box_id"] == "box-ada"


def test_console_open_with_an_unbound_box_still_502s_on_joined_false(
        store, monkeypatch):
    """Fix D negative: with no engine-side binding the portal's joined:False
    still fails the open -- the warning path is only for bound boxes."""
    comp = _comp(store)
    player, _code, err = competition.create_player_with_code(
        store, comp, "Ada", b"secret")
    assert err is None
    store.update_player(player.player_id,
                        claim_url="https://portal.example/r/current",
                        claim_uid="current-vm",
                        claim_expires_at=time.time() + 600)
    _patch_portal(monkeypatch, {
        "url": "https://portal.example/r/current", "joined": False,
        "detail": "automatic join failed: join rejected (403): invalid join code"})

    handler = _ConsoleOpenHandler(store, player.player_id)
    handler._handle_console_open(player.player_id, "")
    assert handler.responses[0][0:2] == ("html", 502)
    actions = [a.action for a in store.list_audit()]
    assert "prebind_join_failed" in actions
    assert "prebind_join_unconfirmed" not in actions


# --- fix A: coherent timeout windows --------------------------------------


def test_open_total_wait_covers_the_portal_worst_case():
    """Fix A coherence: the engine's console-open budget must cover the
    portal's worst-case open job -- the qga boot wait (wvd guest.py
    wait_ready, 120 s) + the prebind join window (wvd server.py
    PREBIND_JOIN_TIMEOUT_S = 240 s, itself sized to the agent join's worst
    case in agent/join.py) + a 30 s mint margin -- with headroom, while
    staying bounded because the wait holds an engine request thread."""
    portal_boot_wait_s = 120.0     # wvd guest.py wait_ready timeout_s
    portal_join_window_s = 240.0   # wvd server.py PREBIND_JOIN_TIMEOUT_S
    mint_margin_s = 30.0
    worst_case = portal_boot_wait_s + portal_join_window_s + mint_margin_s
    assert workshop.OPEN_TOTAL_WAIT_S >= worst_case, (
        "the engine gives up before the portal's open job can finish")
    assert workshop.OPEN_TOTAL_WAIT_S <= worst_case + 120.0, (
        "headroom is unbounded; the wait holds a request thread")
