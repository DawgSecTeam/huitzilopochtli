"""Tests for the closed adversary action vocabulary (architecture.md §12.2).

Covers agent/adversary/actions.py and agent/adversary/executor.py. The
security property under test: exactly 3 allowlisted actions exist
(flush_firewall, kill_service, drop_inert_artifact), none of them provide a
network-egress or shell-injection primitive, and unknown actions fail
closed (raise) rather than silently no-op.
"""
import os
import stat
import re
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from agent.adversary import actions
from agent.adversary.actions import ACTIONS
from agent.adversary import executor
from common.schema import Directive


ACTIONS_SRC = Path(actions.__file__)
EXECUTOR_SRC = Path(executor.__file__)


class FakeCtx:
    """Stand-in for agent.platform.base.PlatformContext; actions don't
    actually touch it in the current implementation."""
    pass


def test_actions_registry_vocabulary():
    # (wall_message): absent from common.adversary.ADVERSARY_ACTIONS, so a
    # scenario can never author it, the checkin handler issues it.
    assert set(ACTIONS.keys()) == {
        "flush_firewall",
        "kill_service",
        "drop_inert_artifact",
        "wall_message",
    }
    assert len(ACTIONS) == 4
    from common.adversary import ADVERSARY_ACTIONS
    assert set(ACTIONS.keys()) == ADVERSARY_ACTIONS | {"wall_message"}


def test_drop_inert_artifact_writes_inert_nonexecutable_file(tmp_path, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_ARTIFACT_DIR", str(tmp_path))
    target = tmp_path / "marker.txt"
    ctx = FakeCtx()

    ACTIONS["drop_inert_artifact"]({"path": "marker.txt"}, ctx)

    assert target.exists()

    content = target.read_text(encoding="utf-8")
    assert content.strip() != ""
    assert not content.startswith("#!")
    assert "\x00" not in content

    mode = os.stat(target).st_mode
    exec_bits = stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    assert mode & exec_bits == 0

    assert stat.S_IMODE(mode) == 0o644


def test_resolve_artifact_path_accepts_nested_path(tmp_path):
    base = tmp_path / "sandbox"
    got = actions._resolve_artifact_path(str(base), "sub/marker.txt")
    assert got == os.path.join(os.path.realpath(base), "sub", "marker.txt")


def test_resolve_artifact_path_rejects_dotdot_escape(tmp_path):
    base = tmp_path / "sandbox"
    assert actions._resolve_artifact_path(str(base), "../outside.txt") is None


def test_resolve_artifact_path_rejects_linked_base(tmp_path):
    # A pre-planted link (junction, on Windows) in place of the base would
    # otherwise redirect the privileged write anywhere.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    base = tmp_path / "sandbox"
    base.symlink_to(elsewhere, target_is_directory=True)
    assert actions._resolve_artifact_path(str(base), "marker.txt") is None


def test_resolve_artifact_path_rejects_link_inside_base(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    base = tmp_path / "sandbox"
    base.mkdir()
    (base / "sub").symlink_to(elsewhere, target_is_directory=True)
    assert actions._resolve_artifact_path(str(base), "sub/marker.txt") is None


def test_drop_inert_artifact_missing_path_is_noop(tmp_path):
    ctx = FakeCtx()
    ACTIONS["drop_inert_artifact"]({}, ctx)


def test_drop_inert_artifact_refuses_hardlinked_target(tmp_path, monkeypatch, capsys):
    """#158/#128: on the Windows code path a pre-planted hard link inside
    the sandbox would make the privileged write truncate the link's other
    target outside it. The action must refuse when st_nlink != 1."""
    monkeypatch.setattr(actions, "_IS_WINDOWS", True)
    base = tmp_path / "sandbox"
    base.mkdir()
    monkeypatch.setenv("HUITZILOPOCHTLI_ARTIFACT_DIR", str(base))

    victim = tmp_path / "victim.txt"
    victim.write_text("precious content\n", encoding="utf-8")
    os.link(victim, base / "marker.txt")  # hard link inside the sandbox
    assert os.lstat(base / "marker.txt").st_nlink == 2

    ACTIONS["drop_inert_artifact"]({"path": "marker.txt"}, FakeCtx())

    assert victim.read_text(encoding="utf-8") == "precious content\n"
    assert (base / "marker.txt").read_text(encoding="utf-8") == \
        "precious content\n"
    assert "hard-linked" in capsys.readouterr().err


def test_drop_inert_artifact_windows_path_writes_fresh_file(tmp_path, monkeypatch):
    """The Windows code path still writes a fresh (unlinked) target."""
    monkeypatch.setattr(actions, "_IS_WINDOWS", True)
    base = tmp_path / "sandbox"
    monkeypatch.setenv("HUITZILOPOCHTLI_ARTIFACT_DIR", str(base))

    ACTIONS["drop_inert_artifact"]({"path": "marker.txt"}, FakeCtx())

    target = base / "marker.txt"
    assert target.exists()
    assert os.lstat(target).st_nlink == 1
    assert "HUITZILOPOCHTLI adversary marker" in target.read_text(encoding="utf-8")


def test_kill_service_calls_systemctl_when_systemd_present():
    ctx = FakeCtx()
    with patch("agent.adversary.actions.os.path.exists", return_value=True), \
         patch("agent.adversary.actions.subprocess.run") as mock_run:
        ACTIONS["kill_service"]({"service": "sshd"}, ctx)

    mock_run.assert_called_once()
    args, kwargs = mock_run.call_args
    cmd = args[0]
    assert cmd == ["systemctl", "stop", "sshd"]
    assert kwargs.get("check") is False
    assert "shell" not in kwargs or kwargs["shell"] is False


def test_kill_service_calls_rc_service_when_no_systemd():
    ctx = FakeCtx()
    with patch("agent.adversary.actions.os.path.exists", return_value=False), \
         patch("agent.adversary.actions.subprocess.run") as mock_run:
        ACTIONS["kill_service"]({"service": "cron"}, ctx)

    mock_run.assert_called_once()
    args, kwargs = mock_run.call_args
    cmd = args[0]
    assert cmd == ["rc-service", "cron", "stop"]
    assert kwargs.get("check") is False


def test_kill_service_missing_service_is_noop():
    ctx = FakeCtx()
    with patch("agent.adversary.actions.subprocess.run") as mock_run:
        ACTIONS["kill_service"]({}, ctx)
    mock_run.assert_not_called()


def test_kill_service_swallows_subprocess_exception():
    ctx = FakeCtx()
    with patch("agent.adversary.actions.os.path.exists", return_value=True), \
         patch("agent.adversary.actions.subprocess.run",
               side_effect=OSError("boom")):
        ACTIONS["kill_service"]({"service": "sshd"}, ctx)


def test_kill_service_refuses_non_service_name_values(capsys):
    """A params value is never allowed to reach systemctl/rc-service as an
    option (leading dash), a path, shell-flavored text, or non-str junk --
    the action runs as root (§12)."""
    ctx = FakeCtx()
    for bad in ("--root=/tmp/evil", "-x", "/etc/passwd", "a b", "a;b",
                ["sshd"]):
        with patch("agent.adversary.actions.subprocess.run") as mock_run:
            ACTIONS["kill_service"]({"service": bad}, ctx)
            mock_run.assert_not_called()
    assert "WARNING: refusing kill_service" in capsys.readouterr().err


def test_kill_service_accepts_realistic_unit_names():
    ctx = FakeCtx()
    for name in ("ssh", "sshd", "nginx.service", "php8.2-fpm",
                 "openvpn@server", "apache2"):
        with patch("agent.adversary.actions.os.path.exists",
                   return_value=True), \
             patch("agent.adversary.actions.subprocess.run") as mock_run:
            ACTIONS["kill_service"]({"service": name}, ctx)
        args, _ = mock_run.call_args
        assert args[0] == ["systemctl", "stop", name]


def test_flush_firewall_uses_iptables_when_present():
    ctx = FakeCtx()
    from types import SimpleNamespace

    def _ok(*_args, **_kwargs):
        return SimpleNamespace(returncode=0)

    with patch("agent.adversary.actions.shutil.which",
               side_effect=lambda tool: "/usr/sbin/iptables" if tool == "iptables" else None), \
         patch("agent.adversary.actions.subprocess.run", side_effect=_ok) as mock_run:
        ACTIONS["flush_firewall"]({}, ctx)

    calls = [c.args[0] for c in mock_run.call_args_list]
    assert ["iptables", "-F"] in calls
    assert ["iptables", "-X"] in calls
    for c in mock_run.call_args_list:
        assert c.kwargs.get("check") is False
        assert "shell" not in c.kwargs or c.kwargs["shell"] is False


def test_flush_firewall_falls_back_to_nft():
    ctx = FakeCtx()
    with patch("agent.adversary.actions.shutil.which",
               side_effect=lambda tool: "/usr/sbin/nft" if tool == "nft" else None), \
         patch("agent.adversary.actions.subprocess.run") as mock_run:
        ACTIONS["flush_firewall"]({}, ctx)

    mock_run.assert_called_once_with(
        ["nft", "flush", "ruleset"], check=False, capture_output=True, timeout=10
    )


def test_flush_firewall_noop_when_neither_tool_present():
    ctx = FakeCtx()
    with patch("agent.adversary.actions.shutil.which", return_value=None), \
         patch("agent.adversary.actions.subprocess.run") as mock_run:
        ACTIONS["flush_firewall"]({}, ctx)
    mock_run.assert_not_called()


def test_flush_firewall_swallows_subprocess_exception():
    ctx = FakeCtx()
    with patch("agent.adversary.actions.shutil.which",
               side_effect=lambda tool: "/usr/sbin/iptables" if tool == "iptables" else None), \
         patch("agent.adversary.actions.subprocess.run",
               side_effect=RuntimeError("boom")):
        ACTIONS["flush_firewall"]({}, ctx)


def test_flush_firewall_falls_back_to_nft_when_iptables_raises():
    ctx = FakeCtx()

    runs = []

    def fake_run(cmd, **kwargs):
        runs.append(list(cmd))
        if cmd[0] == "iptables":
            raise PermissionError("no caps")

    with patch("agent.adversary.actions.shutil.which", return_value="/usr/sbin/x"), \
         patch("agent.adversary.actions.subprocess.run", side_effect=fake_run):
        ACTIONS["flush_firewall"]({}, ctx)

    cmds = [r[0] for r in runs]
    assert "iptables" in cmds
    assert "nft" in cmds, "nft fallback was not attempted after iptables failed"


def test_flush_firewall_falls_back_to_nft_when_iptables_returns_nonzero():
    ctx = FakeCtx()
    from types import SimpleNamespace

    def _run(cmd, **kwargs):
        if cmd[0] == "iptables":
            return SimpleNamespace(returncode=1)
        return SimpleNamespace(returncode=0)

    with patch("agent.adversary.actions.shutil.which",
               side_effect=lambda tool: "/usr/sbin/iptables" if tool == "iptables"
                                        else "/usr/sbin/nft" if tool == "nft" else None), \
         patch("agent.adversary.actions.subprocess.run", side_effect=_run) as mock_run:
        ACTIONS["flush_firewall"]({}, ctx)

    cmds = [c.args[0] for c in mock_run.call_args_list]
    assert ["nft", "flush", "ruleset"] in cmds, \
        "nft fallback was not attempted after iptables returned non-zero"
    assert ["iptables", "-X"] not in cmds


def test_flush_firewall_falls_back_to_nft_when_iptables_x_fails():
    """#161/#130: -F succeeding but -X failing (referenced user chains)
    leaves the filter partially flushed; the nft fallback must still run
    instead of being suppressed by the ignored -X returncode."""
    ctx = FakeCtx()
    from types import SimpleNamespace

    def _run(cmd, **kwargs):
        if cmd[:2] == ["iptables", "-X"]:
            return SimpleNamespace(returncode=1)
        return SimpleNamespace(returncode=0)

    with patch("agent.adversary.actions.shutil.which",
               side_effect=lambda tool: "/usr/sbin/iptables" if tool == "iptables"
                                        else "/usr/sbin/nft" if tool == "nft" else None), \
         patch("agent.adversary.actions.subprocess.run", side_effect=_run) as mock_run:
        ACTIONS["flush_firewall"]({}, ctx)

    cmds = [c.args[0] for c in mock_run.call_args_list]
    assert ["iptables", "-F"] in cmds
    assert ["iptables", "-X"] in cmds
    assert ["nft", "flush", "ruleset"] in cmds, \
        "nft fallback was suppressed by the failed iptables -X"


def test_execute_dispatches_to_correct_action():
    ctx = FakeCtx()
    directive = Directive(event_id="e1", action="drop_inert_artifact",
                            params={"path": "/tmp/whatever-not-used"})

    fake_fn = MagicMock()
    with patch.dict(executor.ACTIONS, {"drop_inert_artifact": fake_fn}):
        executor.execute(directive, ctx)

    fake_fn.assert_called_once_with(directive.params, ctx)


def test_execute_dispatches_kill_service_with_params():
    ctx = FakeCtx()
    directive = Directive(event_id="e2", action="kill_service",
                            params={"service": "nginx"})

    fake_fn = MagicMock()
    with patch.dict(executor.ACTIONS, {"kill_service": fake_fn}):
        executor.execute(directive, ctx)

    fake_fn.assert_called_once_with({"service": "nginx"}, ctx)


def test_execute_unknown_action_raises_unknown_directive_error():
    ctx = FakeCtx()
    directive = Directive(event_id="e3", action="exfiltrate_data", params={})

    with pytest.raises(executor.UnknownDirectiveError):
        executor.execute(directive, ctx)


def test_execute_unknown_action_does_not_run_any_action():
    ctx = FakeCtx()
    directive = Directive(event_id="e4", action="not_a_real_action", params={})

    fakes = {name: MagicMock() for name in ACTIONS}
    with patch.dict(executor.ACTIONS, fakes, clear=True):
        with pytest.raises(executor.UnknownDirectiveError):
            executor.execute(directive, ctx)
    for fn in fakes.values():
        fn.assert_not_called()


# Security-critical: no network egress / shell-injection primitives, ever.

FORBIDDEN_SUBSTRINGS = [
    "socket.socket",
    "socket.connect",
    "http.client",
    "urllib.request",
    "requests.",
    "shell=True",
]


@pytest.mark.parametrize("path", [ACTIONS_SRC, EXECUTOR_SRC])
def test_no_forbidden_network_or_shell_primitives(path):
    source = path.read_text(encoding="utf-8")
    for forbidden in FORBIDDEN_SUBSTRINGS:
        assert forbidden not in source, (
            f"forbidden substring {forbidden!r} found in {path} -- "
            "this module must never gain a network-egress or shell-injection "
            "primitive (architecture.md §12.2 / §2.7)"
        )


def test_kill_service_uses_sc_exe_on_windows(monkeypatch):
    calls = []
    monkeypatch.setattr(actions, "_IS_WINDOWS", True)
    monkeypatch.setattr(actions.subprocess, "run",
                        lambda argv, **kw: calls.append(argv))
    actions._kill_service({"service": "atd"}, None)
    assert calls == [["sc.exe", "stop", "atd"]]


def test_flush_firewall_uses_netsh_on_windows(monkeypatch):
    """Windows flushes rules via netsh reset, then disables all profiles so
    the effective policy stays ACCEPT: a bare reset re-enables filtering
    with the default inbound-block policy, which disabled the RDP rules and
    locked players out of their console (wave-4 live finding)."""
    calls = []
    monkeypatch.setattr(actions, "_IS_WINDOWS", True)
    monkeypatch.setattr(actions.subprocess, "run",
                        lambda argv, **kw: calls.append(argv))
    actions._flush_firewall({}, None)
    assert calls == [["netsh", "advfirewall", "reset"],
                     ["netsh", "advfirewall", "set", "allprofiles", "state", "off"],
                     ["netsh", "advfirewall", "set", "allprofiles", "state", "off"]]


def test_flush_firewall_windows_disable_runs_even_when_reset_fails(monkeypatch):
    """A timed-out reset must never skip the compensating disable (wave-4
    live finding: one shared try block left the box bricked)."""
    import subprocess
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        if argv == ["netsh", "advfirewall", "reset"]:
            raise subprocess.TimeoutExpired(argv, 300)
        return None

    monkeypatch.setattr(actions, "_IS_WINDOWS", True)
    monkeypatch.setattr(actions.subprocess, "run", fake_run)
    actions._flush_firewall({}, None)
    assert calls == [["netsh", "advfirewall", "reset"],
                     ["netsh", "advfirewall", "set", "allprofiles", "state", "off"],
                     ["netsh", "advfirewall", "set", "allprofiles", "state", "off"]]


def test_flush_firewall_windows_swallows_exceptions(monkeypatch):
    def boom(argv, **kw):
        raise OSError("no netsh")
    monkeypatch.setattr(actions, "_IS_WINDOWS", True)
    monkeypatch.setattr(actions.subprocess, "run", boom)
    actions._flush_firewall({}, None)  # must not raise
