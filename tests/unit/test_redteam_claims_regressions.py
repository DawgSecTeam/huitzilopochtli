"""Focused regressions for claim, recovery, and transaction hardening."""
import contextlib
import json
import threading
import time
from types import SimpleNamespace

import pytest

from common.schema import SCHEMA_VERSION
from engine import admin_operations, claims, competition, leaderboard, pools
from engine import scenario as scenario_mod, sweeper
from engine import workshop
from engine.routes import public as public_routes
from engine.routes.admin import AdminRoutesMixin
from engine.store import Store


def _rubric(name="ClaimComp"):
    return {"schema_version": SCHEMA_VERSION, "scenario_name": name,
            "scenario_version": 1, "entries": []}


@pytest.fixture()
def store(tmp_path):
    value = Store(str(tmp_path / "engine.db"))
    scenario_mod.save_scenario_record(value, _rubric(), {}, [])
    return value


def _make_comp(store, slug="claim-comp", name="Claim Comp"):
    comp = competition.create_competition(
        store, slug=slug, name=name, scenario_name="ClaimComp",
        scenario_version=1, max_players=8, duration_s=3600,
        workshop_pool_code="POOL1")
    store.start_competition(comp.id)
    return store.get_competition(comp.id)


@pytest.fixture()
def comp(store):
    return _make_comp(store)


@pytest.fixture()
def player(store, comp):
    created, _code, error = competition.create_player_with_code(
        store, comp, "Ada", b"secret")
    assert error is None
    return store.get_player(created.player_id)


@pytest.fixture(autouse=True)
def _offline_portal(monkeypatch):
    monkeypatch.setattr(workshop, "provision_is_running", lambda *a, **kw: False)
    # Ready claims start an autowarm thread; these unit tests only exercise the
    # database transition, not a second provisioning sweep.
    monkeypatch.setattr(claims, "autowarm_thread_entry", lambda *a, **kw: None)


def _portal_error(status):
    error = workshop.WorkshopError(f"HTTP {status}")
    error.status = status
    return error


class _PlayerActionHandler(AdminRoutesMixin):
    """Minimal admin handler for player-action route regressions."""

    def __init__(self, store):
        self.store = store
        self.server_secret = b"secret"
        self.client_address = ("127.0.0.1", 12345)
        self.flash_store = None
        self.responses = []

    def _admin_actor(self):
        return True, "admin", None, "cookie"

    def _read_form(self):
        return {"csrf": "token"}

    def _check_csrf(self, _session, _form):
        return True

    def _send_json(self, status, payload):
        self.responses.append(("json", status, payload))

    def _send_html(self, status, _payload):
        self.responses.append(("html", status, None))

    def _redirect(self, location):
        self.responses.append(("redirect", 302, location))

    def _public_base(self):
        return "https://engine.example"


class _PublicOpenHandler(public_routes.PublicRoutesMixin):
    """Minimal public handler for console-open expiry regressions."""

    def __init__(self, store, player_id):
        self.store = store
        self.player_id = player_id
        self.server_secret = b"secret"
        self.client_address = ("127.0.0.1", 12345)
        self.headers = {}
        self.form = {}
        self.responses = []

    def _admin_actor(self):
        return False, None, None, None

    def _verified_player_id(self):
        return self.player_id

    def _rate_limited(self, _action):
        return False

    def _public_base(self):
        return "https://engine.example"

    def _read_form(self):
        return self.form

    def _send_json(self, status, payload):
        self.responses.append(("json", status, payload))

    def _send_html(self, status, body):
        self.responses.append(("html", status, body))

    def _redirect(self, location, **_kwargs):
        self.responses.append(("redirect", 302, location))


def test_check_csrf_accepts_the_normal_hex_token():
    token = claims.player_csrf(b"secret", "player-1")
    assert claims.check_csrf(b"secret", "player-1", token)


@pytest.mark.parametrize("token", ["é", "\ud800", "\udfff", ["hex"], 123])
def test_check_csrf_malformed_form_values_fail_without_raising(token):
    assert not claims.check_csrf(b"secret", "player-1", token)


@pytest.mark.parametrize("handle", ["\ud800", "team\udfff", "\ud800name"])
def test_member_handle_rejects_lone_surrogates(handle):
    assert competition.validate_member_handle(handle) is None


@pytest.mark.parametrize("handle", ["team-7", "Zoë", "two words"])
def test_member_handle_still_accepts_valid_unicode_text(handle):
    assert competition.validate_member_handle(handle) == handle


@pytest.mark.parametrize("name", ["Ada\ud800", "\udfff"])
def test_display_name_rejects_lone_surrogates(name):
    assert competition.validate_display_name(name) == "Name contains lone surrogates."


def test_join_codes_use_six_character_alphabet_space():
    codes = [competition.generate_join_code() for _ in range(64)]
    assert all(len(code) == 6 for code in codes)
    assert all(set(code) <= set(competition._CODE_ALPHABET) for code in codes)
    # This is the recommendation-#19 regression: the old four-character space
    # was only 31**4 values and could be exhausted within one code lifetime.
    assert len(competition._CODE_ALPHABET) ** len(codes[0]) > 31 ** 4


def test_seat_recovery_code_rotates_at_the_window_boundary():
    window = claims.SEAT_RECOVERY_WINDOW_S
    boundary = 20 * window
    before = claims.seat_recovery_code(b"secret", "player-1", now=boundary - 1)
    assert before == claims.seat_recovery_code(
        b"secret", "player-1", now=boundary - 100)
    after = claims.seat_recovery_code(b"secret", "player-1", now=boundary)
    assert after != before
    assert len(after) == 40
    int(after, 16)


def test_public_recovery_verifier_expires_the_previous_window():
    window = claims.SEAT_RECOVERY_WINDOW_S
    boundary = 30 * window
    old = claims.seat_recovery_code(b"secret", "player-1", now=boundary - 1)
    new = claims.seat_recovery_code(b"secret", "player-1", now=boundary)
    verify = public_routes._verify_seat_recovery_code
    assert verify(b"secret", "player-1", old.encode("ascii"), boundary - 1)
    assert not verify(b"secret", "player-1", old.encode("ascii"), boundary)
    assert verify(b"secret", "player-1", new.encode("ascii"), boundary)


def test_admin_recover_seat_uses_the_current_window_and_audit_source(
        store, comp, player, monkeypatch):
    window = claims.SEAT_RECOVERY_WINDOW_S
    boundary = 40 * window
    clock = [boundary - 1]
    monkeypatch.setattr(claims.time, "time", lambda: clock[0])
    handler = _PlayerActionHandler(store)
    handler._handle_admin_player_action(player.player_id, "recover-seat")
    clock[0] = boundary
    handler._handle_admin_player_action(player.player_id, "recover-seat")
    codes = [response[2]["recovery_code"] for response in handler.responses]
    assert len(codes) == 2 and codes[0] != codes[1]
    audits = [row for row in store.list_audit()
              if row.action == "player_recovery_code"]
    assert len(audits) == 2
    assert {row.remote_addr for row in audits} == {"127.0.0.1"}


@pytest.mark.parametrize("status", [404, 410])
def test_poll_clears_a_dead_redeem_ticket(store, comp, player, monkeypatch,
                                           status):
    store.update_player(player.player_id, claim_ticket="dead-ticket")
    monkeypatch.setattr(claims, "config", lambda: ("https://portal.example", "secret"))

    def gone(*_args, **_kwargs):
        raise _portal_error(status)

    monkeypatch.setattr(claims.workshop, "poll_ticket", gone)
    fresh = claims.poll(store, store.get_player(player.player_id), force=True)
    assert fresh.claim_ticket is None
    assert f"HTTP {status}" in fresh.claim_error


@pytest.mark.parametrize("status", [404, 410])
def test_release_ticket_missing_from_portal_is_finished(status, monkeypatch):
    monkeypatch.setattr(claims, "config", lambda: ("https://portal.example", "secret"))

    def gone(*_args, **_kwargs):
        raise _portal_error(status)

    monkeypatch.setattr(claims.workshop, "poll_ticket", gone)
    assert claims._resolve_release_ticket(
        "https://portal.example", "secret", "dead-ticket") == (True, None)


def test_ready_uid_without_url_derives_the_portal_url(store, comp, player,
                                                       monkeypatch):
    store.update_player(player.player_id, claim_ticket="ready-ticket")
    monkeypatch.setattr(claims, "config", lambda: ("https://portal.example/", "secret"))
    monkeypatch.setattr(
        claims.workshop, "poll_ticket",
        lambda *_args, **_kwargs: {"status": "ready", "uid": "vm /?"})
    fresh = claims.poll(store, store.get_player(player.player_id), force=True)
    assert fresh.claim_uid == "vm /?"
    assert fresh.claim_url == "https://portal.example/r/vm%20%2F%3F"
    assert fresh.claim_ticket is None


def test_end_is_idempotent_and_stale_schedule_end_cannot_resurrect_it(
        store, comp, player):
    stale = store.get_competition(comp.id)
    store.set_player_status(player.player_id, "running")
    scheduled_at = time.time() + 1000
    store.update_competition(comp.id, scheduled_end_at=scheduled_at)
    assert admin_operations.end_competition(
        store, comp.id, "admin", "127.0.0.1") is True
    ended = store.get_competition(comp.id)
    assert ended.status == "ended"
    # Ending preserves the schedule metadata for the audit/history view; a
    # stale Schedule End request still cannot resurrect the competition.
    assert ended.scheduled_end_at == scheduled_at
    assert store.get_player(player.player_id).status == "finished"
    assert admin_operations.end_competition(
        store, comp.id, "admin", "127.0.0.1") is False
    with pytest.raises(competition.ScheduleRefused):
        competition.schedule_end(store, stale, time.time() + 2000)
    assert store.get_competition(comp.id).scheduled_end_at == scheduled_at
    audits = [row for row in store.list_audit() if row.action == "competition_end"]
    assert len(audits) == 1
    assert audits[0].remote_addr == "127.0.0.1"


def test_schedule_end_rejects_a_stale_caller_after_another_schedule(
        store, comp):
    stale = store.get_competition(comp.id)
    now = time.time()
    first = competition.schedule_end(store, stale, now + 1000, now=now)
    with pytest.raises(competition.ScheduleRefused):
        competition.schedule_end(store, stale, now + 2000, now=now)
    assert store.get_competition(comp.id).scheduled_end_at == \
        first.scheduled_end_at


def test_cross_competition_name_occupancy_is_checked_atomically(store, comp):
    _make_comp(store, slug="other-comp", name="Other Comp")
    other = store.get_competition_by_slug("other-comp")
    first, _code, error = competition.create_player_with_code(
        store, comp, "Ada", b"secret")
    assert error is None and first is not None
    second, _code, error = competition.create_player_with_code(
        store, other, "Ada", b"secret")
    assert second is None
    assert error == "That name is already in use in another live competition."


def test_shared_leaderboard_ranks_use_standard_competition_ranking(
        store, monkeypatch):
    rows = [SimpleNamespace(total=total, box_id=f"box-{index}",
                            scenario_name="ClaimComp", updated_at=index)
            for index, total in enumerate([30, 20, 20, 10], start=1)]
    monkeypatch.setattr(store, "get_scores", lambda _name: rows)
    assert [row["rank"] for row in leaderboard.get_leaderboard(store, "ClaimComp")] == \
        [1, 2, 2, 4]


def test_reissue_requests_keep_database_and_portal_on_the_same_code(
        store, comp, player, monkeypatch):
    """The player lock covers both the transaction and portal prebind push."""
    slot = store.list_run_slots(player.player_id)[0]
    store.set_slot_claim(slot.slot_id, "https://portal.example/r/vm-1",
                         uid="vm-1", ticket="claim-ticket")
    # The refactored reissue handler reads pools.config() (claims.config is
    # only a re-export; patching it does not affect pools' own lookups).
    monkeypatch.setattr(pools, "config", lambda: ("https://portal.example", "secret"))
    real_mint = claims.mint_join_code
    mint_lock = threading.Lock()
    push_lock = threading.Lock()
    mints = []
    pushes = []
    first_push_started = threading.Event()
    release_first_push = threading.Event()
    second_mint = threading.Event()

    def mint(*args, **kwargs):
        code = real_mint(*args, **kwargs)
        with mint_lock:
            mints.append(code)
            count = len(mints)
        if count == 2:
            second_mint.set()
        return code

    def push(_base, _uid, code, **_kwargs):
        with push_lock:
            pushes.append(code)
            first_code = mints[0] if mints else None
        if code == first_code:
            first_push_started.set()
            assert release_first_push.wait(5)

    monkeypatch.setattr(claims, "mint_join_code", mint)
    monkeypatch.setattr(workshop, "push_prebind", push)
    handlers = [_PlayerActionHandler(store), _PlayerActionHandler(store)]
    errors = []

    def invoke(handler):
        try:
            handler._handle_admin_player_action(player.player_id, "reissue")
        except BaseException as exc:  # pragma: no cover - failure is asserted below
            errors.append(exc)

    first = threading.Thread(target=invoke, args=(handlers[0],))
    second = threading.Thread(target=invoke, args=(handlers[1],))
    first.start()
    assert first_push_started.wait(5)
    second.start()
    second_minted_early = second_mint.wait(0.1)
    release_first_push.set()
    first.join(5)
    second.join(5)
    assert not first.is_alive() and not second.is_alive()
    assert not errors
    assert not second_minted_early, "the second transaction entered before the first push"
    assert len(mints) == len(pushes) == 2
    assert all(response[0] == "json" and response[1] == 200
               for handler in handlers for response in handler.responses)
    assert store.get_player(player.player_id).join_code_plain == pushes[-1]


def test_expired_reservation_is_reclaimed_when_starting(
        store, comp, player, monkeypatch):
    store.update_player(
        player.player_id, claim_url="https://portal.example/r/old",
        claim_uid="old-vm", claim_expires_at=time.time() - 1)
    monkeypatch.setattr(claims, "config",
                        lambda: ("https://portal.example", "secret"))
    monkeypatch.setattr(claims, "ensure_pool", lambda *a, **kw: ("pool", None))
    released = []
    monkeypatch.setattr(claims, "_release_uid",
                        lambda _base, uid: released.append(uid) or True)
    monkeypatch.setattr(
        claims.workshop, "claim_vm",
        lambda *_args, **_kwargs: {
            "url": "https://portal.example/r/new", "uid": "new-vm",
            "expires_at": time.time() + 600,
        })
    result = claims.start(store, store.get_competition(comp.id),
                          store.get_player(player.player_id))
    fresh = store.get_player(player.player_id)
    assert result.get("ok") is True
    assert released == ["old-vm"]
    assert fresh.claim_uid == "new-vm"
    assert fresh.claim_url == "https://portal.example/r/new"


def test_public_console_open_rejects_an_expired_reservation(
        store, comp, player, monkeypatch):
    store.update_player(
        player.player_id, claim_url="https://portal.example/r/old",
        claim_uid="old-vm", claim_expires_at=time.time() - 1)
    monkeypatch.setattr(claims, "config",
                        lambda: ("https://portal.example", "secret"))
    monkeypatch.setattr(claims.workshop, "open_vm",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(
                            AssertionError("expired VM must not be opened")))
    handler = _PublicOpenHandler(store, player.player_id)
    handler._handle_console_open(player.player_id, "")
    assert handler.responses[0][0:2] == ("html", 410)


def test_public_console_open_still_opens_a_current_reservation(
        store, comp, player, monkeypatch):
    store.update_player(
        player.player_id, claim_url="https://portal.example/r/current",
        claim_uid="current-vm", claim_expires_at=time.time() + 600)
    # The refactored console-open handler reads pools.config() and
    # workshop.open_vm directly; patch the modules it actually uses.
    monkeypatch.setattr(pools, "config",
                        lambda: ("https://portal.example", "secret"))
    monkeypatch.setattr(
        workshop, "open_vm",
        lambda *_args, **_kwargs: {"url": "https://portal.example/r/current"})
    handler = _PublicOpenHandler(store, player.player_id)
    handler._handle_console_open(player.player_id, "")
    assert handler.responses[0][0:2] == ("redirect", 302)
    assert handler.responses[0][2] == "https://portal.example/r/current"


def test_public_console_links_hide_expiry_and_accept_lone_surrogates():
    record = SimpleNamespace(
        claim_url="https://portal.example/r/\ud800",
        claim_expires_at=time.time() + 600)
    link = public_routes._public_console_link(record, "player-1")
    assert link and link.startswith("/api/public/join/player-1/open?")
    record.claim_expires_at = time.time() - 1
    assert public_routes._public_console_link(record, "player-1") is None
    assert not claims.workshop.valid_console_url(
        "https://portal.example", "https://portal.example/r/\ud800")


def test_sweeper_reclaims_an_expired_reservation_before_retry(
        store, comp, player, monkeypatch):
    store.update_player(
        player.player_id, claim_url="https://portal.example/r/stale",
        claim_uid="stale-vm", claim_expires_at=time.time() - 1)
    observed = []

    def fake_reclaim(_store, _comp, _player, **kwargs):
        observed.append(kwargs)
        return {"ok": True}

    monkeypatch.setattr(claims, "reclaim", fake_reclaim)
    monkeypatch.setattr(sweeper, "config", lambda: ("", ""))
    monkeypatch.setattr(sweeper, "autowarm_tick", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(sweeper, "_maybe_auto_end", lambda *_args, **_kwargs: None)
    stats = {key: 0 for key in (
        "retried", "polled", "rotated", "cleaned", "auto_ended", "deferred",
        "released_boxes", "release_errors", "autowarmed")}
    sweeper._sweep_one(store, store.get_competition(comp.id), b"secret",
                       time.time(), stats)
    assert stats["retried"] == 1
    assert observed[0]["expected_url"] == "https://portal.example/r/stale"


def test_sweeper_retry_branch_also_uses_the_observed_url_as_cas(
        store, comp, player, monkeypatch):
    slot = store.list_run_slots(player.player_id)[0]
    raw = "https://portal.example/r/retry-stale"
    store.set_slot_claim(slot.slot_id, raw, uid="retry-stale-vm",
                         expires_at=time.time() - 1)
    store.update_run_slot(slot.slot_id, status="reclaiming",
                          claim_last_attempt_at=0, claim_attempts=0)
    observed = []

    def fake_reclaim(_store, _comp, _player, **kwargs):
        observed.append(kwargs)
        return {"ok": True}

    monkeypatch.setattr(claims, "reclaim", fake_reclaim)
    monkeypatch.setattr(sweeper, "config", lambda: ("", ""))
    monkeypatch.setattr(sweeper, "autowarm_tick", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(sweeper, "_maybe_auto_end", lambda *_args, **_kwargs: None)
    stats = {key: 0 for key in (
        "retried", "polled", "rotated", "cleaned", "auto_ended", "deferred",
        "released_boxes", "release_errors", "autowarmed")}
    sweeper._sweep_one(store, store.get_competition(comp.id), b"secret",
                       time.time(), stats)
    assert stats["retried"] == 1
    assert observed[0]["expected_url"] == raw


def test_admin_retry_claim_supplies_the_stale_url_as_cas(
        store, comp, player, monkeypatch):
    slot = store.list_run_slots(player.player_id)[0]
    raw = "https://portal.example/r/admin-stale"
    store.set_slot_claim(slot.slot_id, raw, uid="admin-stale-vm",
                         expires_at=time.time() - 1)
    observed = []

    def fake_reclaim(_store, _comp, _player, **kwargs):
        observed.append(kwargs)
        return {"ok": True}

    monkeypatch.setattr(claims, "reclaim", fake_reclaim)
    handler = _PlayerActionHandler(store)
    handler._handle_admin_player_action(player.player_id, "retry-claim")
    assert observed[0]["expected_url"] == raw


def test_reclaim_expected_url_leaves_a_concurrent_replacement_intact(
        store, comp, player):
    store.update_player(
        player.player_id, claim_url="https://portal.example/r/replacement",
        claim_uid="replacement-vm", claim_expires_at=time.time() + 600)
    result = claims.reclaim(
        store, store.get_competition(comp.id), store.get_player(player.player_id),
        expected_url="https://portal.example/r/stale")
    fresh = store.get_player(player.player_id)
    assert result.get("ok") is True
    assert fresh.claim_url == "https://portal.example/r/replacement"
    assert fresh.claim_uid == "replacement-vm"
    assert fresh.claim_expires_at is not None


def test_reclaim_rechecks_expected_url_inside_the_write_transaction(
        store, comp, player, monkeypatch):
    old_url = "https://portal.example/r/old"
    replacement_url = "https://portal.example/r/replacement"
    store.update_player(
        player.player_id, claim_url=old_url, claim_uid="old-vm",
        claim_expires_at=time.time() - 1)
    monkeypatch.setattr(claims, "config",
                        lambda: ("https://portal.example", "secret"))
    monkeypatch.setattr(claims, "start", lambda *_args, **_kwargs: {"ok": True})
    released = []
    monkeypatch.setattr(claims, "_release_uid",
                        lambda _base, uid: released.append(uid) or True)
    real_atomic = store.atomic
    replaced = False

    @contextlib.contextmanager
    def replace_before_transaction():
        nonlocal replaced
        if not replaced:
            replaced = True
            store.update_player(
                player.player_id, claim_url=replacement_url,
                claim_uid="replacement-vm", claim_expires_at=time.time() + 600)
        with real_atomic():
            yield

    monkeypatch.setattr(store, "atomic", replace_before_transaction)
    result = claims.reclaim(
        store, store.get_competition(comp.id), store.get_player(player.player_id),
        expected_url=old_url)
    fresh = store.get_player(player.player_id)
    assert result.get("ok") is True
    assert fresh.claim_url == replacement_url
    assert fresh.claim_uid == "replacement-vm"
    assert released == []


def test_simultaneous_reclaims_only_replace_the_expected_url(
        store, comp, player, monkeypatch):
    old_url = "https://portal.example/r/old"
    new_url = "https://portal.example/r/new"
    store.update_player(
        player.player_id, claim_url=old_url, claim_uid="old-vm",
        claim_expires_at=time.time() - 1)
    monkeypatch.setattr(claims, "config",
                        lambda: ("https://portal.example", "secret"))
    monkeypatch.setattr(claims, "ensure_pool", lambda *a, **kw: ("pool", None))
    released = []
    monkeypatch.setattr(claims, "_release_uid",
                        lambda _base, uid: released.append(uid) or True)
    entered = threading.Event()
    finish_first = threading.Event()
    second_started = threading.Event()
    calls = []
    results = []

    def fake_claim(*_args, **_kwargs):
        calls.append(1)
        entered.set()
        if len(calls) == 1:
            assert finish_first.wait(5)
        return {"url": new_url, "uid": "new-vm",
                "expires_at": time.time() + 600}

    monkeypatch.setattr(claims.workshop, "claim_vm", fake_claim)

    def run_reclaim(second=False):
        if second:
            second_started.set()
        results.append(claims.reclaim(
            store, store.get_competition(comp.id),
            store.get_player(player.player_id), expected_url=old_url))

    first = threading.Thread(target=run_reclaim)
    first.start()
    assert entered.wait(5)
    second = threading.Thread(target=run_reclaim, kwargs={"second": True})
    second.start()
    assert second_started.wait(5)
    finish_first.set()
    first.join(5)
    second.join(5)
    assert not first.is_alive() and not second.is_alive()
    assert len(calls) == 1
    assert released == ["old-vm"]
    assert all(result.get("ok") is True for result in results)
    fresh = store.get_player(player.player_id)
    assert fresh.claim_url == new_url
    assert fresh.claim_uid == "new-vm"


@pytest.mark.parametrize("expired", [True, False])
def test_public_reclaim_filters_expired_result_urls(
        store, comp, player, monkeypatch, expired):
    raw = "https://portal.example/r/reclaim"
    store.update_player(
        player.player_id, claim_url=raw, claim_uid="reclaim-vm",
        claim_expires_at=time.time() + (-1 if expired else 600))
    handler = _PublicOpenHandler(store, player.player_id)
    handler.headers["Accept"] = "application/json"
    handler.form = {
        "csrf": claims.player_csrf(handler.server_secret, player.player_id),
        "expected_url": raw,
    }
    monkeypatch.setattr(claims, "reclaim", lambda *_args, **_kwargs: {
        "ok": True, "url": raw})
    handler._handle_public_reclaim(player.player_id)
    kind, status, payload = handler.responses[-1]
    assert (kind, status) == ("json", 200)
    assert raw not in json.dumps(payload)
    if expired:
        assert payload["url"] is None
    else:
        assert payload["url"].startswith(
            f"/api/public/join/{player.player_id}/open?")


def test_claim_status_keeps_raw_portal_url_out_of_public_payload(
        store, comp, player, monkeypatch):
    raw = "https://portal.example/r/private"
    store.update_player(
        player.player_id, claim_url=raw, claim_uid="private-vm",
        claim_error="portal detail", claim_expires_at=time.time() + 600)
    monkeypatch.setattr(claims, "poll", lambda *_args, **_kwargs: player)
    monkeypatch.setattr(claims, "rotate_code_if_needed",
                        lambda *_args, **_kwargs: False)
    handler = _PublicOpenHandler(store, player.player_id)
    handler._handle_claim_status(player.player_id)
    _kind, status, payload = handler.responses[-1]
    assert status == 200
    # Raw workshop diagnostics remain seat-scoped, while the unauthenticated
    # JSON shape never exposes the portal's private reservation URL.
    assert payload["claim_error"] == "portal detail"
    assert raw not in json.dumps(payload)
    assert payload["claim_url"].startswith(
        f"/api/public/join/{player.player_id}/open?")


def test_console_link_encodes_a_lone_surrogate_scenario():
    link = claims.console_link(
        "player-1", "https://portal.example/r/vm", scenario_name="\ud800")
    assert link and "%ED%A0%80" in link


@pytest.mark.parametrize("member_session", [False, True])
def test_team_link_rotation_requires_the_captain_session(
        store, comp, player, member_session):
    handler = _PublicOpenHandler(store, player.player_id)
    handler.form = {
        "csrf": claims.player_csrf(handler.server_secret, player.player_id),
        "action": "rotate",
    }
    handler._current_player = lambda: (
        store.get_player(player.player_id), store.get_competition(comp.id))
    handler._player_session = lambda: (
        player.player_id, "member" if member_session else None)
    old_token = player.team_token_plain
    handler._handle_team_manage(comp.slug)
    fresh = store.get_player(player.player_id)
    if member_session:
        assert handler.responses[-1][0:2] == ("html", 403)
        assert fresh.team_token_plain == old_token
    else:
        assert handler.responses[-1][0:2] == ("redirect", 302)
        assert fresh.team_token_plain != old_token


def test_record_error_tolerates_a_lone_surrogate_without_exposing_it(
        store, comp, player):
    claims._record_error(store, player, "portal detail \ud800")
    fresh = store.get_player(player.player_id)
    assert fresh.claim_error
    assert "portal detail" in fresh.claim_error
    assert "\ud800" not in fresh.claim_error
