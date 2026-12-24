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
