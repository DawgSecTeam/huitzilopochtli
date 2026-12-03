"""Unit tests for agent/notify.py: score baseline diffing + best-effort alerts.

The subprocess shell-outs are recorded via a fake agent.notify._run (never
executed), and _live_sessions is pinned so tests never touch a real desktop
session or pop a toast on the build machine.
"""
import json
import os
import stat

import pytest

from agent import notify


@pytest.fixture
def state_path(tmp_path):
    return notify.state_path_for(str(tmp_path / "report.html"))


def test_first_run_returns_none_and_baselines(state_path):
    """No baseline yet -> None (silent) but the baseline must be recorded."""
    assert notify.consume_delta(state_path, 50, "v1") is None
    assert notify._load_state(state_path) == {
        "total": 50, "scenario_version": "v1",
    }


def test_gain_and_penalty_deltas(state_path):
    assert notify.consume_delta(state_path, 50, "v1") is None
    assert notify.consume_delta(state_path, 65, "v1") == 15
    assert notify.consume_delta(state_path, 60, "v1") == -5


def test_zero_delta_is_zero_not_none(state_path):
    """0 means 'compared, unchanged' (announce skips it); None means 'no
    baseline to compare against'. They are different facts."""
    notify.consume_delta(state_path, 50, "v1")
    assert notify.consume_delta(state_path, 50, "v1") == 0


def test_scenario_version_change_resets_baseline(state_path):
    """A rebuilt scenario changes the scoring surface; the first grade of the
    new scenario must not be reported as a gain/loss against the old one."""
    notify.consume_delta(state_path, 50, "v1")
    assert notify.consume_delta(state_path, 10, "v2") is None
    assert notify.consume_delta(state_path, 12, "v2") == 2


def test_corrupt_state_file_treated_as_no_baseline(state_path):
    with open(state_path, "w", encoding="utf-8") as f:
        f.write("{definitely not json")
    assert notify.consume_delta(state_path, 50, "v1") is None


def test_malformed_state_fields_treated_as_no_baseline(state_path):
    for bad in (
        {"total": "50", "scenario_version": "v1"},
        {"total": True, "scenario_version": "v1"},
        {"total": 50, "scenario_version": 1.5},
        {"total": 50},
        [50, "v1"],
    ):
        with open(state_path, "w", encoding="utf-8") as f:
            json.dump(bad, f)
        assert notify.consume_delta(state_path, 50, "v1") is None, bad


def test_int_scenario_version_round_trip(state_path):
    """The schema's scenario_version is an INT (§6.4) and that is what the agent actually
    passes (manifest.scenario_version)."""
    assert notify.consume_delta(state_path, 10, 1) is None
    assert notify.consume_delta(state_path, 30, 1) == 20
    assert notify.consume_delta(state_path, 25, 1) == -5


def test_unwritable_state_dir_does_not_raise(tmp_path):
    locked = tmp_path / "ro"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        state_path = notify.state_path_for(str(locked / "report.html"))
        assert notify.consume_delta(state_path, 50, "v1") is None
    finally:
        locked.chmod(0o700)


class _Recorder:
    """Stands in for agent.notify._run, recording argv instead of exec'ing."""

    def __init__(self, ok=True):
        self.calls = []
        self.ok = ok

    def __call__(self, cmd, timeout):
        self.calls.append(cmd)
        return self.ok

    def wavs(self):
        return [c for c in self.calls if c[-1].endswith(".wav")]

    def toast(self):
        return next(c for c in self.calls if "notify-send" in c)


@pytest.fixture
def sessions(monkeypatch):
    users = [("sysadmin", 12345)]
    monkeypatch.setattr(notify, "_live_sessions", lambda: users)
    return users


def test_announce_gain_plays_sound_and_toast(monkeypatch, sessions):
    rec = _Recorder()
    monkeypatch.setattr(notify, "_run", rec)
    notify.announce(10, 85, title="Observatory")

    play = rec.wavs()[0]
    assert play[-1].startswith("/tmp/huitz-gain-")
    assert play[:4] == ["sudo", "-u", "sysadmin", "env"]
    assert "XDG_RUNTIME_DIR=/run/user/12345" in play
    assert "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/12345/bus" in play

    toast = rec.toast()
    ns = toast.index("notify-send")
    assert toast[toast.index("-u", ns) + 1] == "normal"
    assert "Observatory — points gained" in toast
    assert any("+10 pts" in part for part in toast)


def test_announce_penalty_uses_alarm_and_critical_urgency(monkeypatch, sessions):
    rec = _Recorder()
    monkeypatch.setattr(notify, "_run", rec)
    notify.announce(-5, 80, title="Observatory")

    assert rec.wavs()[0][-1].startswith("/tmp/huitz-penalty-")
    toast = rec.toast()
    ns = toast.index("notify-send")
    assert toast[toast.index("-u", ns) + 1] == "critical"
    assert "penalty applied" in " ".join(toast)
    assert any("a scored setting was undone" in part for part in toast)


def test_announce_extracts_the_embedded_sounds(monkeypatch, sessions):
    """The temp wav must byte-match the vendored asset and be world-readable,
    so the desktop user's player can open a root-written file."""
    import agent.sounds
    captured = []

    def rec(cmd, timeout):
        if cmd[-1].endswith(".wav") and not captured:
            with open(cmd[-1], "rb") as f:
                captured.append((f.read(), os.stat(cmd[-1]).st_mode))
        return True

    monkeypatch.setattr(notify, "_run", rec)
    notify.announce(1, 2, title="T")
    data, mode = captured[0]
    assert data == agent.sounds.wave_bytes("gain")
    assert mode & 0o444 == 0o444


def test_announce_dbus_send_fallback_when_notify_send_missing(
        monkeypatch, sessions):
    rec = _Recorder(ok=False)
    monkeypatch.setattr(notify, "_run", rec)
    notify.announce(-2, 20, title="T")
    fallback = next(
        c for c in rec.calls if "org.freedesktop.Notifications.Notify" in c
    )
    assert "--session" in fallback
    assert any(part == "string:T — penalty applied" for part in fallback)


def test_announce_no_session_still_falls_back_to_root_playback(monkeypatch):
    rec = _Recorder()
    monkeypatch.setattr(notify, "_run", rec)
    monkeypatch.setattr(notify, "_live_sessions", lambda: [])
    notify.announce(3, 30, title="T")
    play = rec.wavs()[0]
    assert play[0] != "sudo"
    assert not any("notify-send" in c for c in rec.calls)


def test_announce_all_tools_missing_is_silent(monkeypatch, sessions):
    rec = _Recorder(ok=False)
    monkeypatch.setattr(notify, "_run", rec)
    notify.announce(-1, 1, title="T")
    assert rec.calls


def test_announce_disabled_or_zero_is_a_noop(monkeypatch, sessions):
    rec = _Recorder()
    monkeypatch.setattr(notify, "_run", rec)
    notify.announce(10, 85, title="T", enabled=False)
    notify.announce(0, 85, title="T")
    assert rec.calls == []


def test_announce_never_raises(monkeypatch, sessions, capsys):
    def explode(cmd, timeout):
        raise RuntimeError("boom")
    monkeypatch.setattr(notify, "_run", explode)
    notify.announce(5, 55, title="T")
    assert "WARNING" in capsys.readouterr().err


def test_copy_fallback_title():
    summary, _, _ = notify._copy(1, 10, "")
    assert summary.startswith("Scoring engine —")


def test_run_true_only_on_zero_exit(monkeypatch):
    from subprocess import CompletedProcess
    monkeypatch.setattr(
        notify.subprocess, "run",
        lambda cmd, timeout, **k: CompletedProcess(args=cmd, returncode=0))
    assert notify._run(["true"], 1.0) is True


def test_run_false_on_nonzero_exit(monkeypatch):
    """rc != 0 (no session bus, dead audio stack, ...) is a failure. A clean
    exit alone used to be reported as success, silently skipping the
    paplay/aplay and notify-send/dbus-send fallback chains."""
    from subprocess import CompletedProcess
    monkeypatch.setattr(
        notify.subprocess, "run",
        lambda cmd, timeout, **k: CompletedProcess(args=cmd, returncode=3))
    assert notify._run(["paplay", "x.wav"], 1.0) is False


def test_paplay_failure_falls_through_to_aplay_chain(monkeypatch):
    from subprocess import CompletedProcess
    seen = []

    def fake_run(cmd, timeout, **kwargs):
        seen.append(cmd)
        return CompletedProcess(args=cmd, returncode=1 if cmd[0] == "sudo" else 0)

    monkeypatch.setattr(notify.subprocess, "run", fake_run)
    notify._play_sound("gain", "sysadmin", 12345)

    def player(cmd):
        return next(t for t in cmd if t in ("paplay", "aplay"))

    assert [player(c) for c in seen] == ["paplay", "aplay", "aplay"]
    assert seen[0][0] == "sudo" and seen[1][0] == "sudo"
    assert seen[2][0] == "aplay"


def test_sound_file_is_unpredictable_readable_and_removed(monkeypatch):
    """Root writes the WAV into world-writable /tmp: the name must be
    random (a fixed name lets a local user pre-plant a symlink and redirect
    root's write + chmod), readable by the desktop user while it plays, and
    gone afterwards."""
    seen = []

    def fake_run(cmd, timeout):
        path = cmd[-1]
        st = os.lstat(path)
        seen.append((path, stat.S_ISREG(st.st_mode), stat.S_IMODE(st.st_mode),
                     os.path.getsize(path)))
        return True

    monkeypatch.setattr(notify, "_run", fake_run)
    notify._play_sound("gain", "sysadmin", 12345)
    notify._play_sound("gain", "sysadmin", 12345)

    (p1, reg, mode, size), (p2, *_rest) = seen
    assert p1 != p2 and p1.startswith("/tmp/huitz-gain-")
    assert reg and mode == 0o644 and size > 0
    assert not os.path.exists(p1) and not os.path.exists(p2)


def test_sound_file_removed_even_if_player_raises(monkeypatch):
    seen = []

    def boom(cmd, timeout):
        seen.append(cmd[-1])
        raise RuntimeError("player exploded")

    monkeypatch.setattr(notify, "_run", boom)
    with pytest.raises(RuntimeError):
        notify._play_sound("penalty", None, None)
    assert seen and not os.path.exists(seen[0])


class _FakeWinsound:
    SND_MEMORY = 1
    SND_NODEFAULT = 2

    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def PlaySound(self, data, flags):  # noqa: N802 — winsound's name
        self.calls.append((data, flags))
        if self.fail:
            raise RuntimeError("no audio endpoint")


def test_windows_announce_is_silent_in_session_zero(monkeypatch, capsys):
    """The agent always runs as a SYSTEM task on a Windows box: session 0 has
    no audio endpoint and no shell, so trying costs a warning per score
    change. Staying silent is the correct outcome, not a failure."""
    import sys
    monkeypatch.setattr(notify, "_IS_WINDOWS", True)
    monkeypatch.setattr(notify, "_run", lambda *a, **k: True)
    winsound = _FakeWinsound()
    monkeypatch.setitem(sys.modules, "winsound", winsound)
    for session in (None, "Services"):
        if session is None:
            monkeypatch.delenv("SESSIONNAME", raising=False)
        else:
            monkeypatch.setenv("SESSIONNAME", session)
        notify._announce_windows("gain", "summary", "body")
    assert winsound.calls == []
    assert capsys.readouterr().err == ""


def test_windows_announce_plays_sound_in_an_interactive_session(monkeypatch):
    import sys
    monkeypatch.setattr(notify, "_IS_WINDOWS", True)
    monkeypatch.setenv("SESSIONNAME", "Console")
    monkeypatch.setattr(notify, "_run", lambda *a, **k: True)
    winsound = _FakeWinsound()
    monkeypatch.setitem(sys.modules, "winsound", winsound)
    notify._announce_windows("gain", "summary", "body")
    assert len(winsound.calls) == 1


def test_repeated_cosmetic_failures_warn_once(monkeypatch, capsys):
    """One missing endpoint must not print a line per score change; the
    report is the player's channel either way."""
    import sys
    monkeypatch.setattr(notify, "_IS_WINDOWS", True)
    monkeypatch.setenv("SESSIONNAME", "Console")
    monkeypatch.setattr(notify, "_run", lambda *a, **k: True)
    monkeypatch.setitem(sys.modules, "winsound", _FakeWinsound(fail=True))
    monkeypatch.setattr(notify, "_WARNED_ONCE", set())
    notify._announce_windows("gain", "summary", "body")
    notify._announce_windows("gain", "summary", "body")
    assert capsys.readouterr().err.count("sound playback failed") == 1
