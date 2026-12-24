"""Regressions for the wave-2 bug-hunt engine fixes.

Covers: join_instructions type validation on draft creation (raw sqlite
binding errors used to leak to the admin client), and the console-open
retry loop (a first Windows claim outlasts the portal's ~40 s open wait,
so a single open_vm call 502'd while the claim completed in the background).
"""
import inspect
import time

import pytest

from engine import admin_operations, workshop
from engine import scenario as scenario_mod
from engine.store import Store


def _make_store(tmp_path, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_POOL_TEMPLATE_VM_ID", "180")
    monkeypatch.setenv("HUITZILOPOCHTLI_POOL_TEMPLATE_USER", "postmaster")
    monkeypatch.setenv("HUITZILOPOCHTLI_POOL_TEMPLATE_PASSWORD", "pw")
    store = Store(str(tmp_path / "engine.db"))
    scenario_mod.sync_box_scenarios(store)
    return store


def _draft_body(**over):
    body = {"name": "T", "scenario_name": "Broadneck Post",
            "max_players": 4, "duration_s": 3600}
    body.update(over)
    return body


# --- join_instructions must be validated before it reaches the DB layer,
# where a non-scalar used to surface as a raw sqlite3 binding error.

@pytest.mark.parametrize("bad", [["a"], 5, True, {"x": 1}, 3.5])
def test_create_draft_rejects_non_string_join_instructions(tmp_path, monkeypatch, bad):
    store = _make_store(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="join_instructions"):
        admin_operations.create_draft(store, _draft_body(join_instructions=bad))


def test_create_draft_accepts_string_join_instructions(tmp_path, monkeypatch):
    store = _make_store(tmp_path, monkeypatch)
    comp = admin_operations.create_draft(
        store, _draft_body(join_instructions="Bring a towel."))
    assert comp.join_instructions == "Bring a towel."


def test_create_draft_accepts_absent_join_instructions(tmp_path, monkeypatch):
    store = _make_store(tmp_path, monkeypatch)
    comp = admin_operations.create_draft(store, _draft_body())
    assert comp.join_instructions in (None, "")


# --- open_vm_wait: retry while the portal says the open job is still running.

def _status_error(status, message="still starting"):
    err = workshop.WorkshopError(message)
    err.status = status
    return err


def test_open_vm_wait_retries_503_then_succeeds(monkeypatch):
    calls = []

    def fake_open_vm(base_url, uid, timeout=45.0, secret=None):
        calls.append(uid)
        if len(calls) < 3:
            raise _status_error(503)
        return {"valid": True, "url": "https://guac.example/?token=abc"}

    monkeypatch.setattr(workshop, "open_vm", fake_open_vm)
    monkeypatch.setattr(workshop.time, "sleep", lambda s: None)
    result = workshop.open_vm_wait("http://portal.example", "uid-1",
                                   total_timeout=60.0)
    assert result["url"] == "https://guac.example/?token=abc"
    assert len(calls) == 3


def test_open_vm_wait_retries_429_and_timeout(monkeypatch):
    calls = []

    def fake_open_vm(base_url, uid, timeout=45.0, secret=None):
        calls.append(uid)
        if len(calls) == 1:
            raise _status_error(429, "slow down")
        if len(calls) == 2:
            raise workshop.WorkshopTimeout("workshop portal request timed out")
        return {"valid": True, "url": "https://guac.example/?token=abc"}

    monkeypatch.setattr(workshop, "open_vm", fake_open_vm)
    monkeypatch.setattr(workshop.time, "sleep", lambda s: None)
    result = workshop.open_vm_wait("http://portal.example", "uid-1",
                                   total_timeout=60.0)
    assert result["valid"] is True
    assert len(calls) == 3


@pytest.mark.parametrize("status", [400, 401, 404, 405, 500])
def test_open_vm_wait_propagates_other_statuses_immediately(monkeypatch, status):
    calls = []

    def fake_open_vm(base_url, uid, timeout=45.0, secret=None):
        calls.append(uid)
        raise _status_error(status, "nope")

    monkeypatch.setattr(workshop, "open_vm", fake_open_vm)
    monkeypatch.setattr(workshop.time, "sleep", lambda s: None)
    with pytest.raises(workshop.WorkshopError) as excinfo:
        workshop.open_vm_wait("http://portal.example", "uid-1", total_timeout=60.0)
    assert getattr(excinfo.value, "status", None) == status
    assert len(calls) == 1


def test_open_vm_wait_propagates_plain_errors_immediately(monkeypatch):
    calls = []

    def fake_open_vm(base_url, uid, timeout=45.0, secret=None):
        calls.append(uid)
        raise workshop.WorkshopError("workshop portal unreachable: refused")

    monkeypatch.setattr(workshop, "open_vm", fake_open_vm)
    monkeypatch.setattr(workshop.time, "sleep", lambda s: None)
    with pytest.raises(workshop.WorkshopError, match="unreachable"):
        workshop.open_vm_wait("http://portal.example", "uid-1", total_timeout=60.0)
    assert len(calls) == 1


def test_open_vm_wait_gives_up_at_the_total_deadline(monkeypatch):
    calls = []

    def fake_open_vm(base_url, uid, timeout=45.0, secret=None):
        calls.append(uid)
        raise _status_error(503)

    monkeypatch.setattr(workshop, "open_vm", fake_open_vm)
    started = time.monotonic()
    with pytest.raises(workshop.WorkshopError):
        workshop.open_vm_wait("http://portal.example", "uid-1", total_timeout=0.6)
    elapsed = time.monotonic() - started
    assert elapsed < 5.0  # real sleeps are capped by the remaining budget
    assert 1 <= len(calls) <= 4


def test_workshop_timeout_is_a_workshop_error():
    assert issubclass(workshop.WorkshopTimeout, workshop.WorkshopError)


def test_console_open_uses_the_waiting_variant():
    from engine.routes import public
    src = inspect.getsource(public.PublicRoutesMixin._handle_console_open)
    assert "open_vm_wait" in src
    assert "workshop.open_vm(" not in src


# --- Wave-2 security findings: join-code oracle, failed-guess auditing and
# rate limiting, admin Basic-auth brute force, scenario-upload audit gap.


def _scenario_store(tmp_path):
    """Store with one live competition (mirrors tests/unit/test_competition.py)."""
    from common.schema import SCHEMA_VERSION
    from engine import competition, scenario as scenario_mod
    from engine.store import Store

    rubric = {
        "schema_version": SCHEMA_VERSION,
        "scenario_name": "TestComp",
        "scenario_version": 1,
        "entries": [
            {"check_id": "banner", "category": "vuln",
             "matcher": {"tag": "equals", "value": "ok"}, "points": 10,
             "sla": None},
        ],
    }
    store = Store(str(tmp_path / "engine.db"))
    scenario_mod.save_scenario_record(store, rubric, {}, [])
    comp = competition.create_competition(
        store, slug="test-comp", name="Test Comp",
        scenario_name="TestComp", scenario_version=1,
        max_players=2, duration_s=3600, workshop_pool_code=None)
    store.start_competition(comp.id)
    return store, store.get_competition(comp.id)


def _join_body(code, pub, box_id="box-x"):
    import base64
    from common.version import AGENT_VERSION
    return {
        "join_code": code, "box_id": box_id,
        "public_key": base64.b64encode(pub).decode("ascii"),
        "agent_version": AGENT_VERSION, "scenario_name": "TestComp",
        "scenario_version": 1,
    }


def test_join_bad_signature_is_indistinguishable_from_unknown_code(tmp_path):
    from common import canon
    from common.crypto import signing
    from engine import competition

    store, comp = _scenario_store(tmp_path)
    secret = b"s"
    _player, code, err = competition.create_player_with_code(store, comp, "Ada", secret)
    assert err is None
    priv, pub = signing.keypair()

    # Unknown code, correctly self-signed.
    body = _join_body("WRONG123", pub)
    sig = signing.sign(priv, canon.canonicalize(body))
    status_unknown, payload_unknown = competition.handle_join(store, body, sig, secret)

    # Live code, garbage signature.
    body = _join_body(code, pub)
    status_bad_sig, payload_bad_sig = competition.handle_join(
        store, body, b"\x00" * 64, secret)

    # A guesser must not be able to tell live codes from dead ones.
    assert status_unknown == status_bad_sig == 403
    assert payload_unknown == payload_bad_sig == {"error": "invalid join code"}


def _fake_admin_handler(store, monkeypatch, password="pw"):
    import base64
    from engine.http_support import _RateLimiter
    from engine.server import Handler

    monkeypatch.setenv("HUITZILOPOCHTLI_ADMIN_USER", "admin")
    monkeypatch.setenv("HUITZILOPOCHTLI_ADMIN_PASSWORD", password)
    monkeypatch.delenv("HUITZILOPOCHTLI_TRUST_PROXY", raising=False)
    h = Handler.__new__(Handler)
    h.store = store
    h.admin_token = ""
    h.headers = {}
    h.client_address = ("203.0.113.9", 12345)
    h.rate_limiter = None
    h.auth_fail_limiter = _RateLimiter(6, 5)
    h.join_fail_limiter = None
    sent = []
    h._send_json = lambda status, payload: sent.append((status, payload))
    return h, sent


def _basic(user, password):
    import base64
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def test_admin_basic_gate_audits_then_429s(tmp_path, monkeypatch):
    from engine.store import Store
    store = Store(str(tmp_path / "engine.db"))
    h, sent = _fake_admin_handler(store, monkeypatch)
    h.headers = {"Authorization": _basic("admin", "wrong")}

    for _ in range(5):
        assert h._admin_basic_auth_gate() is False  # falls through to normal 403
    rows = [r for r in store.list_audit(limit=50)
            if r.action == "admin_basic_auth_failed"]
    assert len(rows) == 5
    assert rows[0].remote_addr == "203.0.113.9"

    # Bucket empty: the next failure is answered 429 right here.
    assert h._admin_basic_auth_gate() is True
    assert sent and sent[-1][0] == 429
    # No further audit rows once the bucket is empty (no log flooding).
    rows = [r for r in store.list_audit(limit=50)
            if r.action == "admin_basic_auth_failed"]
    assert len(rows) == 5


def test_admin_basic_gate_honors_valid_credentials_and_sessions(tmp_path, monkeypatch):
    from engine import auth
    from engine.store import Store
    store = Store(str(tmp_path / "engine.db"))
    h, sent = _fake_admin_handler(store, monkeypatch)

    h.headers = {"Authorization": _basic("admin", "pw")}
    assert h._admin_basic_auth_gate() is False
    assert sent == []

    # A valid session cookie wins over stale cached Basic credentials, so a
    # signed-in admin is never locked out by them.
    token, _csrf = auth.new_session(store, "admin")
    h.headers = {"Cookie": f"{auth.COOKIE_NAME}={token}",
                 "Authorization": _basic("admin", "wrong")}
    for _ in range(8):
        assert h._admin_basic_auth_gate() is False
    assert sent == []
    rows = [r for r in store.list_audit(limit=50)
            if r.action == "admin_basic_auth_failed"]
    assert rows == []


def test_join_failures_are_audited_and_rate_limited_wiring():
    from engine.routes import api
    src = inspect.getsource(api.ApiRoutesMixin._handle_join)
    assert "join_fail_limiter" in src
    assert "join_rejected" in src
    assert "429" in src


def test_scenario_upload_is_audited_wiring():
    from engine.routes import api
    src = inspect.getsource(api.ApiRoutesMixin._handle_admin_upload_scenario)
    assert "scenario_upload" in src


def test_admin_basic_gate_wired_into_get_and_post():
    from engine import server as srv
    assert "_admin_basic_auth_gate" in inspect.getsource(srv.Handler.do_GET)
    assert "_admin_basic_auth_gate" in inspect.getsource(srv.Handler.do_POST)
