"""Regression tests for the packaging/ + tests/proxmox/ security fixes.

Each test pins the fixed behavior of one finding so a refactor cannot
silently reintroduce it:
- #168/#131: the OpenRC agent script must not hard-require net (honor mode
  runs offline; the systemd unit uses the soft Wants=network-online.target)
- #169/#111: packaging/README.md must document the real
  allow_unsigned_manifest semantics (unsigned manifests always fail closed)
- #171/#133: huitz-agent-task.ps1 must propagate the agent's exit code
  instead of masking failure with an unconditional exit 0
- #27/#32: tests/proxmox/proxmox_helper.guest_file_write must shell-quote
  every path in its sh -c reassembly command
"""
import os
import shlex
from unittest import mock

PACKAGING = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packaging"
)


def _read(name):
    with open(os.path.join(PACKAGING, name), encoding="utf-8") as f:
        return f.read()


def test_openrc_net_dependency_is_soft():
    """#168/#131: `need net` is a hard dependency — OpenRC refuses to start
    the service without it, so an honor-mode box (which needs no network)
    could never start offline. `use net` orders after net when present but
    never blocks startup, matching the systemd unit's Wants=."""
    src = _read("huitzilopochtli-agent.openrc")
    depend = src[src.index("depend()"):]
    # Ignore comment lines: only real depend directives count.
    directives = [ln for ln in depend.splitlines() if not ln.strip().startswith("#")]
    body = "\n".join(directives)
    assert "need net" not in body, "hard net dependency blocks offline honor startup"
    assert "use net" in body


def test_readme_documents_unsigned_manifest_fail_closed():
    """#169/#111: the README must not promise warn-and-proceed where the
    code fails closed. agent/manifest.py refuses any manifest missing the
    _signature field even when allow_unsigned_manifest is set; the opt-out
    only skips verification of a signed manifest whose key file is absent."""
    readme = _read("README.md")
    assert "allow_unsigned_manifest" in readme
    section = readme.split("allow_unsigned_manifest", 1)[1]
    # The corrected doc states the narrow semantics and the hard fail-closed.
    assert "_signature" in section
    assert "always" in section.lower()


def test_win_task_script_propagates_agent_exit_code():
    """#171/#133: an unconditional `exit 0` made every scheduled-task run
    report 0x0 even when the agent failed. The wrapper must capture
    $LASTEXITCODE right after the agent call (before icacls, also native,
    can clobber it) and exit with it."""
    ps1 = _read("huitz-agent-task.ps1")
    assert "$agentExit = $LASTEXITCODE" in ps1
    assert "exit $agentExit" in ps1
    assert not ps1.rstrip().endswith("exit 0")
    # captured before the icacls *command* (also native) can clobber it
    assert ps1.index("$agentExit = $LASTEXITCODE") < ps1.index("icacls $forensics")


def test_guest_file_write_shell_quotes_paths(monkeypatch):
    """#27/#32: the chunk-reassembly `sh -c` command interpolated the
    caller-supplied path unquoted — a space or metacharacter would split
    the word or inject shell syntax. Every path must go through
    shlex.quote, and the quoted command must parse back to the exact
    paths."""
    from tests.proxmox import proxmox_helper as h

    monkeypatch.setenv("PROXMOX_NODE", "pve")
    commands = []

    def fake_guest_exec(proxmox, vmid, command, timeout_s=60):
        commands.append(command)
        return {"exitcode": 0, "out-data": "", "err-data": ""}

    monkeypatch.setattr(h, "guest_exec", fake_guest_exec)

    proxmox = mock.MagicMock()
    path = "/tmp/weird dir/$(touch pwned).txt"
    # Force the chunked path (> _FILE_WRITE_MAX_CHUNK_BYTES) so the
    # sh -c reassembly command is built at all.
    content = b"x" * (h._FILE_WRITE_MAX_CHUNK_BYTES + 10)
    h.guest_file_write(proxmox, 100, path, content)

    assert len(commands) == 1
    argv = commands[0]
    assert argv[:2] == ["sh", "-c"]
    command = argv[2]
    # Every interpolated path appears in quoted form...
    assert shlex.quote(path) in command
    assert shlex.quote(f"{path}.part0") in command
    assert shlex.quote(f"{path}.part1") in command
    # ...and the command parses back to exactly the real paths (no
    # splitting, no injection).
    words = shlex.split(command)
    assert path in words
    assert f"{path}.part0" in words
    assert f"{path}.part1" in words
