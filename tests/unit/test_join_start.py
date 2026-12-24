"""`huitz join` must start the agent on both platforms."""
import types

import agent.join as join_mod


class _Ok:
    returncode = 0


def _windows_start(monkeypatch, config=None, wait=None):
    """Record the schtasks calls of a Windows start (no real sleep, no poll)."""
    calls = []
    monkeypatch.setattr(join_mod, "os", types.SimpleNamespace(name="nt"))
    monkeypatch.setattr(join_mod, "subprocess",
                        types.SimpleNamespace(run=lambda args, **kw: calls.append(args) or _Ok()))
    monkeypatch.setattr(join_mod.time, "sleep", lambda _s: None)
    if wait is not None:
        monkeypatch.setattr(join_mod, "_wait_for_checkin", wait)
    join_mod._start_agent(config)
    return calls


def test_windows_join_ends_a_stale_instance_then_enables_and_runs(monkeypatch):
    """`/Run` is a silent no-op against an already-running instance, so a stale
    one is ended first and the fresh start cannot be swallowed by IgnoreNew."""
    calls = _windows_start(monkeypatch)
    assert calls == [
        ["schtasks", "/End", "/TN", "HuitzilopochtliAgent"],
        ["schtasks", "/Change", "/TN", "HuitzilopochtliAgent", "/ENABLE"],
        ["schtasks", "/Run", "/TN", "HuitzilopochtliAgent"],
    ]


def test_windows_join_does_not_restart_a_task_that_checked_in(monkeypatch):
    """A confirmed first check-in is the whole success criterion: no retry."""
    calls = _windows_start(monkeypatch, config=types.SimpleNamespace(),
                           wait=lambda _config, _timeout: True)
    assert calls == [
        ["schtasks", "/End", "/TN", "HuitzilopochtliAgent"],
        ["schtasks", "/Change", "/TN", "HuitzilopochtliAgent", "/ENABLE"],
        ["schtasks", "/Run", "/TN", "HuitzilopochtliAgent"],
    ]


def test_windows_join_notes_a_slow_first_collection_without_restarting(
        monkeypatch, capsys):
    """The join runs inside the portal's guest-exec budget (wvd server.py
    PREBIND_JOIN_TIMEOUT_S = 240 s), so a slow first collection is noted --
    never waited out and never reported as a failed join: the binding is
    recorded and the code is spent, so a failure here would send the player
    to retry with a burnt code (the engine now answers such re-joins
    idempotently, but the wait still stays small). Recovery from a wedged
    loop is the agent's own first-check-in deadline."""
    calls = _windows_start(monkeypatch, config=types.SimpleNamespace(),
                           wait=lambda _config, _timeout: False)
    assert calls == [
        ["schtasks", "/End", "/TN", "HuitzilopochtliAgent"],
        ["schtasks", "/Change", "/TN", "HuitzilopochtliAgent", "/ENABLE"],
        ["schtasks", "/Run", "/TN", "HuitzilopochtliAgent"],
    ]
    err = capsys.readouterr().err
    assert "no check-in yet" in err and "agent.log" in err


def test_windows_join_wait_stays_inside_the_portal_exec_budget():
    """A generous wait would overrun the portal's join window (wvd server.py
    PREBIND_JOIN_TIMEOUT_S) and turn a good join into a reported failure."""
    assert join_mod._FIRST_CHECKIN_WAIT_S <= 30


def test_checkin_landed_reads_the_awaiting_engine_flag(monkeypatch, tmp_path):
    """The loop writes a placeholder before the first attempt, so file
    existence proves nothing -- only the flag separates waiting from answered."""
    config = types.SimpleNamespace(report_path=str(tmp_path / "report.html"))
    monkeypatch.setattr(join_mod.agent.snapshot, "read",
                        lambda _p: {"awaiting_engine": True})
    assert join_mod._checkin_landed(config) is False
    monkeypatch.setattr(join_mod.agent.snapshot, "read", lambda _p: {"mode": "ranked"})
    assert join_mod._checkin_landed(config) is True
    monkeypatch.setattr(join_mod.agent.snapshot, "read",
                        lambda _p: (_ for _ in ()).throw(OSError("gone")))
    assert join_mod._checkin_landed(config) is False


def test_linux_join_enables_the_first_working_unit(monkeypatch):
    calls = []
    monkeypatch.setattr(join_mod, "os", types.SimpleNamespace(name="posix"))
    monkeypatch.setattr(join_mod, "subprocess",
                        types.SimpleNamespace(run=lambda args, **kw: calls.append(args) or _Ok()))
    join_mod._start_agent()
    assert calls == [["systemctl", "enable", "--now",
                      "huitzilopochtli-agent.service"]]


def test_agent_start_failures_are_fatal(monkeypatch):
    monkeypatch.setattr(join_mod, "os", types.SimpleNamespace(name="posix"))

    def boom(*a, **kw):
        raise OSError("no systemd here")

    monkeypatch.setattr(join_mod, "subprocess", types.SimpleNamespace(run=boom))
    try:
        join_mod._start_agent()
    except join_mod.JoinError as exc:
        assert "agent service" in str(exc)
    else:
        raise AssertionError("a failed agent start must fail the join")


def test_windows_agent_start_failure_is_fatal(monkeypatch):
    monkeypatch.setattr(join_mod, "os", types.SimpleNamespace(name="nt"))

    class _Fail:
        returncode = 1
        stdout = "ERROR: access denied"
        stderr = ""

    monkeypatch.setattr(join_mod, "subprocess",
                        types.SimpleNamespace(run=lambda *a, **kw: _Fail()))
    try:
        join_mod._start_agent()
    except join_mod.JoinError as exc:
        assert "Windows agent task" in str(exc)
    else:
        raise AssertionError("a failed schtasks call must fail the join")


def test_join_retries_a_busy_engine(monkeypatch):
    """A 503 from the verify gate is transient, not a dead player slot."""
    import io
    import urllib.error
    calls = []

    class _Resp:
        def read(self):
            return b'{"player_name": "Ada"}'
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    class _FakeOpener:
        def open(self, req, timeout=None):
            calls.append(1)
            if len(calls) < 3:
                raise urllib.error.HTTPError(
                    req.full_url, 503, "busy", {},
                    io.BytesIO(b'{"error": "engine busy verifying signatures; retry"}'))
            return _Resp()

    monkeypatch.setattr(join_mod.signing, "sign", lambda *a: b"sig")
    monkeypatch.setattr(join_mod.urllib.request, "build_opener",
                        lambda *a, **k: _FakeOpener())
    monkeypatch.setattr(join_mod.time, "sleep", lambda _s: None)
    out = join_mod._post_join("http://engine", {"box_id": "b1"}, b"k" * 32)
    assert out == {"player_name": "Ada"}
    assert len(calls) == 3


def test_join_does_not_retry_a_bad_code(monkeypatch):
    import io
    import urllib.error
    calls = []

    class _FakeOpener:
        def open(self, req, timeout=None):
            calls.append(1)
            raise urllib.error.HTTPError(
                req.full_url, 403, "forbidden", {},
                io.BytesIO(b'{"error": "invalid join code"}'))

    monkeypatch.setattr(join_mod.signing, "sign", lambda *a: b"sig")
    monkeypatch.setattr(join_mod.urllib.request, "build_opener",
                        lambda *a, **k: _FakeOpener())
    try:
        join_mod._post_join("http://engine", {"box_id": "b1"}, b"k" * 32)
    except join_mod.JoinError as exc:
        assert "invalid join code" in str(exc)
    else:
        raise AssertionError("403 should raise")
    assert len(calls) == 1
