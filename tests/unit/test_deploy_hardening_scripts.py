"""H-02 / H-08 / P2 #21 deploy-surface tests.

- H-02: configure_firewall restricts the engine port to HUITZ_FIREWALL_SOURCES
  when set, and warns when a non-loopback bind leaves it open to all sources;
  the engine's _build_tls_context enforces mTLS client-CA semantics.
- H-08: rotate-admin-token.sh is valid bash and performs the rotation steps.
- P2 #21: the logrotate config exists and install.sh installs it best-effort.
"""
import os
import shutil
import ssl
import subprocess
from pathlib import Path

import pytest

from engine.server import _build_tls_context

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY = REPO_ROOT / "engine" / "deploy"
INSTALL = DEPLOY / "install.sh"
ROTATE = DEPLOY / "rotate-admin-token.sh"
LOGROTATE = DEPLOY / "huitzilopochtli-engine.logrotate"
BASH = shutil.which("bash")


def _function_source(script: Path, name: str) -> str:
    lines = script.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line == f"{name}() {{")
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start:end + 1])


def _run_function(tmp_path, script, name, call, preamble, bin_dir, env=None):
    """Run one extracted shell function with stub binaries FIRST on PATH."""
    run = tmp_path / "run.sh"
    run.write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\n"
        + preamble + "\n" + _function_source(script, name) + "\n" + call + "\n",
        encoding="utf-8")
    run_env = dict(os.environ)
    run_env["PATH"] = str(bin_dir) + os.pathsep + run_env.get("PATH", "")
    run_env.update(env or {})
    return subprocess.run([BASH, str(run)], capture_output=True, text=True,
                          env=run_env)


def _stub(bin_dir, name, body):
    path = bin_dir / name
    path.write_text(f"#!{BASH}\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


# --- H-02: firewall source restriction -------------------------------------


def test_firewall_restricts_port_to_named_sources(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "ufw.log"
    _stub(bin_dir, "ufw", 'printf "%s\\n" "$*" >> "$UFW_LOG"\n')
    result = _run_function(
        tmp_path, INSTALL, "configure_firewall", "configure_firewall",
        preamble="warn() { echo \"WARNING: $*\" >&2; }",
        bin_dir=bin_dir,
        env={"UFW_LOG": str(log), "HUITZ_PORT": "8080",
             "HUITZ_FIREWALL_SOURCES": "203.0.113.10, 198.51.100.0/24"})
    assert result.returncode == 0, result.stderr
    lines = log.read_text(encoding="utf-8").splitlines()
    assert "allow 22/tcp" in lines
    # The broad rule is removed and replaced by per-source rules.
    assert "delete allow 8080/tcp" in lines
    assert "allow from 203.0.113.10 to any port 8080 proto tcp" in lines
    assert "allow from 198.51.100.0/24 to any port 8080 proto tcp" in lines
    assert "allow 8080/tcp" not in lines


def test_firewall_warns_when_nonloopback_bind_is_open_to_all(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _stub(bin_dir, "ufw", "exit 0\n")
    env_file = tmp_path / "engine.env"
    env_file.write_text("HUITZILOPOCHTLI_BIND=0.0.0.0\n", encoding="utf-8")
    result = _run_function(
        tmp_path, INSTALL, "configure_firewall", "configure_firewall",
        preamble="warn() { echo \"WARNING: $*\" >&2; }",
        bin_dir=bin_dir,
        env={"HUITZ_PORT": "8080", "ENV_FILE": str(env_file)})
    assert result.returncode == 0, result.stderr
    assert "open to ALL sources" in result.stderr
    assert "HUITZ_FIREWALL_SOURCES" in result.stderr


def test_firewall_stays_quiet_for_loopback_bind(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _stub(bin_dir, "ufw", "exit 0\n")
    env_file = tmp_path / "engine.env"
    env_file.write_text("HUITZILOPOCHTLI_BIND=127.0.0.1\n", encoding="utf-8")
    result = _run_function(
        tmp_path, INSTALL, "configure_firewall", "configure_firewall",
        preamble="warn() { echo \"WARNING: $*\" >&2; }",
        bin_dir=bin_dir,
        env={"HUITZ_PORT": "8080", "ENV_FILE": str(env_file)})
    assert result.returncode == 0, result.stderr
    assert "open to ALL sources" not in result.stderr


# --- H-02: mTLS client CA ---------------------------------------------------


def test_mtls_ca_without_cert_key_refuses_startup():
    with pytest.raises(RuntimeError, match="TLS_CLIENT_CA requires"):
        _build_tls_context(None, None, "/etc/huitzilopochtli/edge-ca.pem")


def test_no_tls_no_ca_builds_no_context():
    assert _build_tls_context(None, None, "") is None


def test_mtls_context_requires_client_certs(tmp_path):
    if shutil.which("openssl") is None:
        pytest.skip("openssl binary not available")
    ca_key = tmp_path / "ca.key"
    ca_cert = tmp_path / "ca.pem"
    srv_key = tmp_path / "srv.key"
    srv_cert = tmp_path / "srv.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "1",
         "-subj", "/CN=test-ca"], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(srv_key), "-out", str(srv_cert), "-days", "1",
         "-subj", "/CN=localhost"], check=True, capture_output=True)
    ctx = _build_tls_context(str(srv_cert), str(srv_key), str(ca_cert))
    assert ctx is not None
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    plain = _build_tls_context(str(srv_cert), str(srv_key), "")
    assert plain.verify_mode == ssl.CERT_NONE


# --- H-08: rotation script ---------------------------------------------------


def test_rotate_script_is_valid_bash():
    result = subprocess.run([BASH, "-n", str(ROTATE)], capture_output=True,
                            text=True)
    assert result.returncode == 0, result.stderr


def test_rotate_script_covers_the_rotation_steps():
    text = ROTATE.read_text(encoding="utf-8")
    # Updates both the env file and the root credentials file.
    assert "HUITZILOPOCHTLI_ADMIN_TOKEN" in text
    assert "huitz-engine-credentials.txt" in text
    # Purges sessions minted under the old token.
    assert "DELETE FROM admin_sessions" in text
    # Restarts drain-safe and waits for a healthy new process.
    assert "systemctl restart" in text
    assert "started_at" in text
    # Rejects tokens that would break the sed replacement.
    assert "A-Za-z0-9_-" in text


def test_rotate_script_refuses_non_root():
    if os.geteuid() == 0:
        pytest.skip("running as root; cannot exercise the non-root refusal")
    result = subprocess.run([BASH, str(ROTATE)], capture_output=True, text=True)
    assert result.returncode != 0
    assert "must run as root" in result.stderr


# --- P2 #21: logrotate --------------------------------------------------------


def test_logrotate_config_caps_log_growth():
    text = LOGROTATE.read_text(encoding="utf-8")
    assert "/var/log/huitzilopochtli/*.log" in text
    assert "size 50M" in text
    assert "rotate 7" in text
    assert "copytruncate" in text


def test_install_script_installs_logrotate_best_effort():
    text = INSTALL.read_text(encoding="utf-8")
    assert "logrotate" in text
    assert "/etc/logrotate.d/huitzilopochtli-engine" in text
    assert "huitzilopochtli-engine.logrotate" in text


def test_install_script_generates_audit_key_on_fresh_install():
    text = INSTALL.read_text(encoding="utf-8")
    assert "HUITZILOPOCHTLI_AUDIT_KEY" in text
    assert "HUITZ_AUDIT_KEY" in text
