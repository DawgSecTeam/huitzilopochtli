"""The engine installer has to survive a re-deploy onto a box that is already
serving: no ufw installed is normal, and an active unit must be restarted rather
than handed to ``enable --now`` (a no-op that leaves the old process serving the
new tree). These tests exercise the two functions that encode those promises
with stubbed ``ufw``/``systemctl`` plus a few structural checks.
"""
import os
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "engine" / "deploy" / "install.sh"
BASH = shutil.which("bash")


def _text():
    return SCRIPT.read_text(encoding="utf-8")


def _function_source(name):
    lines = _text().splitlines()
    start = next(i for i, line in enumerate(lines) if line == f"{name}() {{")
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start:end + 1])


def _run_function(tmp_path, name, call, preamble, path_dirs, env=None):
    script = tmp_path / "run.sh"
    script.write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\n"
        + preamble + "\n"
        + _function_source(name) + "\n"
        + call + "\n",
        encoding="utf-8",
    )
    run_env = dict(os.environ)
    run_env["PATH"] = os.pathsep.join([str(p) for p in path_dirs])
    run_env.update(env or {})
    return subprocess.run(
        [BASH, str(script)], capture_output=True, text=True, env=run_env)


def _stub(bin_dir, name, body):
    path = bin_dir / name
    path.write_text(f"#!{BASH}\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_install_script_is_valid_bash():
    result = subprocess.run([BASH, "-n", str(SCRIPT)], capture_output=True,
                            text=True)
    assert result.returncode == 0, result.stderr


def test_missing_ufw_is_a_warning_and_the_deploy_continues(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    result = _run_function(
        tmp_path, "configure_firewall", "configure_firewall",
        preamble="warn() { echo \"WARNING: $*\" >&2; }",
        path_dirs=[bin_dir])
    assert result.returncode == 0, result.stderr
    assert "WARNING: ufw is not installed" in result.stderr
    assert "continuing the deploy" in result.stderr


def test_ufw_rules_are_applied_when_ufw_exists(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "ufw.log"
    _stub(bin_dir, "ufw", 'printf "%s\\n" "$*" >> "$UFW_LOG"\n')
    result = _run_function(
        tmp_path, "configure_firewall", "configure_firewall",
        preamble="warn() { echo \"WARNING: $*\" >&2; }",
        path_dirs=[bin_dir],
        env={"UFW_LOG": str(log), "HUITZ_PORT": "8080"})
    assert result.returncode == 0, result.stderr
    assert log.read_text(encoding="utf-8").splitlines() == [
        "allow 22/tcp", "allow 8080/tcp", "--force enable"]


def test_ufw_failure_never_fails_the_deploy(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _stub(bin_dir, "ufw", 'printf "%s\\n" "$*" >> "$UFW_LOG"\nexit 1\n')
    log = tmp_path / "ufw.log"
    result = _run_function(
        tmp_path, "configure_firewall", "configure_firewall",
        preamble="warn() { echo \"WARNING: $*\" >&2; }",
        path_dirs=[bin_dir],
        env={"UFW_LOG": str(log), "HUITZ_PORT": "8080"})
    assert result.returncode == 0, result.stderr
    assert "ufw could not allow 22/tcp" in result.stderr
    assert "ufw could not allow 8080/tcp" in result.stderr
    assert "ufw could not be enabled" in result.stderr


def test_active_unit_is_restarted_not_started(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "systemctl.log"
    _stub(bin_dir, "systemctl", (
        'printf "%s\\n" "$*" >> "$SYSTEMCTL_LOG"\n'
        '[[ "$1" != "is-active" ]] && exit 0\n'
        'exit "${FAKE_ACTIVE_EXIT:-0}"\n'))
    result = _run_function(
        tmp_path, "activate_engine", "activate_engine",
        preamble='UNIT=huitzilopochtli-engine.service\n'
                 'warn() { echo "WARNING: $*" >&2; }',
        path_dirs=[bin_dir],
        env={"SYSTEMCTL_LOG": str(log), "FAKE_ACTIVE_EXIT": "0"})
    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls == [
        "enable huitzilopochtli-engine.service",
        "is-active --quiet huitzilopochtli-engine.service",
        "restart huitzilopochtli-engine.service",
    ]
    assert "restarting it to load the new tree" in result.stdout


def test_inactive_unit_is_started(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "systemctl.log"
    _stub(bin_dir, "systemctl", (
        'printf "%s\\n" "$*" >> "$SYSTEMCTL_LOG"\n'
        '[[ "$1" != "is-active" ]] && exit 0\n'
        'exit "${FAKE_ACTIVE_EXIT:-0}"\n'))
    result = _run_function(
        tmp_path, "activate_engine", "activate_engine",
        preamble='UNIT=huitzilopochtli-engine.service\n'
                 'warn() { echo "WARNING: $*" >&2; }',
        path_dirs=[bin_dir],
        env={"SYSTEMCTL_LOG": str(log), "FAKE_ACTIVE_EXIT": "3"})
    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls == [
        "enable huitzilopochtli-engine.service",
        "is-active --quiet huitzilopochtli-engine.service",
        "start huitzilopochtli-engine.service",
    ]
    assert "starting it" in result.stdout


def test_installer_never_uses_enable_now_on_the_engine_unit():
    text = _text()
    assert 'systemctl enable --now "$UNIT"' not in text
    assert "systemctl enable --now" not in text
    assert 'systemctl restart "$UNIT"' in text
    assert "activate_engine" in text


def test_installer_verifies_active_state_and_port_8080():
    text = _text()
    assert text.count('systemctl is-active --quiet "$UNIT"') >= 2
    assert "http://127.0.0.1:${HUITZ_PORT:-8080}/health" in text
    assert "answered on port ${HUITZ_PORT:-8080}" in text
    assert "did not come back healthy" in text


def test_ufw_is_not_a_required_apt_package():
    text = _text()
    required = ("python3 python3-yaml ca-certificates curl "
                "qemu-guest-agent chrony")
    assert required in text
    assert "python3-yaml ca-certificates curl ufw" not in text
    assert "apt-get install -y -qq ufw" in text
    assert "ufw could not be installed" in text
    assert 'if ! command -v ufw >/dev/null 2>&1; then' in text


def test_installer_retightens_existing_engine_env_on_every_deploy():
    text = _text()
    # One chmod/chown belongs to first creation; the second is unconditional
    # install-time drift correction for upgrades.
    assert text.count('chmod 600 "$ENV_FILE"') >= 2
    assert text.count('chown root:root "$ENV_FILE"') >= 2


def test_backup_unit_can_write_the_live_database_directory():
    unit = (REPO_ROOT / "engine" / "deploy" /
            "huitzilopochtli-backup.service").read_text(encoding="utf-8")
    assert "ReadWritePaths=/var/backups/huitzilopochtli /var/lib/huitzilopochtli" in unit


def test_installer_provisions_header_admin_token_for_new_and_old_installs():
    text = _text()
    assert "HUITZILOPOCHTLI_ADMIN_TOKEN=$ADMIN_TOKEN" in text
    assert "if ! grep -q '^HUITZILOPOCHTLI_ADMIN_TOKEN=' \"$ENV_FILE\"; then" in text
    assert "printf 'HUITZILOPOCHTLI_ADMIN_TOKEN=%s\\n' \"$ADMIN_TOKEN\"" in text


def test_engine_unit_has_bounded_memory_and_restart_limits():
    unit = (REPO_ROOT / "engine" / "deploy" /
            "huitzilopochtli-engine.service").read_text(encoding="utf-8")
    assert "MemoryMax=2G" in unit
    assert "StartLimitIntervalSec=30s" in unit
    assert "StartLimitBurst=5" in unit
    assert "TimeoutStopFailureMode=terminate" in unit
    for directive in (
        "CapabilityBoundingSet=", "AmbientCapabilities=",
        "ProtectKernelTunables=true", "ProtectKernelModules=true",
        "ProtectControlGroups=true", "ProtectProc=invisible",
        "RestrictSUIDSGID=true", "UMask=0077", "LimitNOFILE=8192",
    ):
        assert directive in unit


def _preflight(tmp_path, env_text):
    env_file = tmp_path / "engine.env"
    env_file.write_text(env_text, encoding="utf-8")
    return _run_function(
        tmp_path, "preflight_engine_env", 'preflight_engine_env "$ENV_FILE"',
        preamble='warn() { echo "WARNING: $*" >&2; }',
        path_dirs=["/usr/bin", "/bin"], env={"ENV_FILE": str(env_file)})


def test_preflight_refuses_plaintext_nonloopback_without_opt_in(tmp_path):
    result = _preflight(tmp_path, "HUITZILOPOCHTLI_BIND=0.0.0.0\n")
    assert result.returncode != 0
    assert "HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1" in result.stderr


def test_preflight_accepts_loopback_and_explicit_opt_in(tmp_path):
    assert _preflight(tmp_path, "HUITZILOPOCHTLI_BIND=127.0.0.1\n").returncode == 0
    result = _preflight(
        tmp_path, "HUITZILOPOCHTLI_BIND=0.0.0.0\n"
                  "HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1\n")
    assert result.returncode == 0, result.stderr


def test_preflight_requires_allowed_origin_for_http_portal(tmp_path):
    result = _preflight(
        tmp_path, "HUITZILOPOCHTLI_BIND=127.0.0.1\n"
                  "HUITZILOPOCHTLI_WORKSHOP_URL=http://10.67.70.254:5000\n")
    assert result.returncode != 0
    assert "HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS" in result.stderr
    result = _preflight(
        tmp_path, "HUITZILOPOCHTLI_BIND=127.0.0.1\n"
                  "HUITZILOPOCHTLI_WORKSHOP_URL=http://10.67.70.254:5000\n"
                  "HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS="
                  "http://10.67.70.254:5000\n")
    assert result.returncode == 0, result.stderr


def test_deploy_docs_and_example_name_v141_opt_ins():
    example = (REPO_ROOT / "engine" / "deploy" /
               "engine.env.example").read_text(encoding="utf-8")
    assert "HUITZILOPOCHTLI_ALLOW_PLAINTEXT" in example
    assert "HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS" in example
    readme = (REPO_ROOT / "engine" / "deploy" / "README.md").read_text(
        encoding="utf-8")
    assert "HUITZILOPOCHTLI_ALLOW_PLAINTEXT" in readme
    assert "HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS" in readme
