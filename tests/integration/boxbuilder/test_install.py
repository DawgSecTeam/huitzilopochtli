"""Integration tests for boxbuilder.pipeline.install_box (step 3), both modes.

Honor: drives install_box against a FakeHandle, asserts the right file set
lands (rubric included) and init is enabled.

Ranked: same, but with engine.upload_scenario / mint_enrollment_token patched
to stubs (the real-engine interaction is covered by test_engine_client.py),
asserting rubric is NOT placed and the enrollment token lands in agent_config.json.
"""
import json
import os

import pytest

from boxbuilder import engine as eng_mod
from boxbuilder.artifacts import INSTALL_DIR, RUBRIC_BASENAME
from boxbuilder.pipeline import install_box
from boxbuilder.spec import BoxSpec

HONOR_SCENARIO = {
    "scenario": {"name": "demo", "version": 1, "mode": "honor", "hosts": ["localhost"]},
    "checks": [],
}
RANKED_SCENARIO = {
    "scenario": {"name": "demo-ranked", "version": 1, "mode": "ranked",
                 "hosts": ["localhost"], "engine_url": "https://engine.example.org"},
    "checks": [],
}


def _compile_result(tmp_path, mode):
    ad = tmp_path / "artifacts"
    ad.mkdir(exist_ok=True)
    for name in ("agent.pyz", "manifest.signed.json", "authoring_public_key.b64",
                 "engine_record.json"):
        (ad / name).write_text("x")
    cr = {
        "mode": mode,
        "scenario_name": "demo-ranked" if mode == "ranked" else "demo",
        "engine_url": "https://engine.example.org" if mode == "ranked" else None,
        "agent_pyz": str(ad / "agent.pyz"),
        "manifest": str(ad / "manifest.signed.json"),
        "authoring_public_key": str(ad / "authoring_public_key.b64"),
        "rubric": None,
        "engine_record": str(ad / "engine_record.json"),
    }
    if mode == "honor":
        (ad / "rubric.json").write_text("{}")
        cr["rubric"] = str(ad / "rubric.json")
    return cr


def _spec(mode, provider_name="fake"):
    return BoxSpec(
        scenario_path="/dev/null", nakon_config_path="/dev/null",
        provider={"name": provider_name, "host": "192.0.2.99", "user": "u", "password": "p"},
        base_dir=".",
        scenario=(RANKED_SCENARIO if mode == "ranked" else HONOR_SCENARIO),
        nakon_config={"machines": [{"id": 1, "name": "web01", "configurations": []}]},
    )


def test_install_honor_places_files_and_enables_init(tmp_path, fake_provider_factory,
                                                      fake_provider):
    cr = _compile_result(tmp_path, "honor")
    result = install_box(
        _spec("honor"), artifacts_dir=str(tmp_path), compile_result=cr,
        provider_factory=fake_provider_factory, init_kind="systemd", log=lambda *a: None,
    )
    assert result["ok"] is True
    assert result["mode"] == "honor"
    assert result["init"] == "systemd"
    handle = fake_provider.last_handle
    placed = {os.path.basename(p) for p in result["files"]}
    assert "agent.pyz" in placed
    assert "manifest.signed.json" in placed
    assert "authoring_public_key.b64" in placed
    assert RUBRIC_BASENAME in placed
    assert "agent_config.json" in placed
    assert all(p.startswith(f"{INSTALL_DIR}/") for p in result["files"])
    assert handle.init_kind == "systemd"
    assert result["motd"] == "/etc/update-motd.d/90-huitzilopochtli"
    assert any("install -m 755 /tmp/huitzilopochtli-stage.abc123/huitzilopochtli-motd.sh" in c
               for c in handle.runs)
    assert any(f"mkdir -p {INSTALL_DIR}" in c for c in handle.runs)
    assert any(f"chown -R root:root {INSTALL_DIR}" in c for c in handle.runs)
    assert any(f"chmod 700 {INSTALL_DIR}" in c for c in handle.runs)
    modes = {remote: mode for _, remote, mode in handle.puts}
    assert modes[f"{INSTALL_DIR}/{RUBRIC_BASENAME}"] == 0o600


def test_install_honor_agent_config_shape(tmp_path, fake_provider_factory):
    cr = _compile_result(tmp_path, "honor")
    install_box(_spec("honor"), artifacts_dir=str(tmp_path), compile_result=cr,
                provider_factory=fake_provider_factory, init_kind="none", log=lambda *a: None)
    cfg = json.loads((tmp_path / "artifacts" / "agent_config.json").read_text())
    assert cfg["mode"] == "honor"
    assert cfg["rubric_path"].endswith(f"/{RUBRIC_BASENAME}")
    assert cfg["identity_path"] is None
    assert cfg["checkin_interval_s"] is None


@pytest.mark.parametrize("os_name", ["windows", "posix"])
def test_install_runs_windows_hardening_only_on_windows(
        os_name, tmp_path, fake_provider, fake_provider_factory, monkeypatch):
    start = fake_provider.start

    def start_with_platform(config):
        handle = start(config)
        handle.os_name = os_name
        handle.run_ps = handle.run
        return handle

    monkeypatch.setattr(fake_provider, "start", start_with_platform)
    result = install_box(
        _spec("honor"), artifacts_dir=str(tmp_path),
        compile_result=_compile_result(tmp_path, "honor"),
        provider_factory=fake_provider_factory, init_kind="none", log=lambda *a: None,
    )
    handle = fake_provider.last_handle
    script = "huitz-hardening-win.ps1"
    windows = os_name == "windows"
    assert result["hardening"] is (True if windows else None)
    assert any(remote.endswith(script) for _, remote, _ in handle.puts) == windows
    assert any(script in command for command in handle.runs) == windows


def test_install_ranked_places_files_without_rubric(tmp_path, fake_provider_factory,
                                                     fake_provider, monkeypatch):
    from boxbuilder import engine as eng_mod
    monkeypatch.setattr(eng_mod, "upload_scenario", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(eng_mod, "mint_enrollment_token",
                        lambda *a, **k: "STUB-TOKEN-123")
    cr = _compile_result(tmp_path, "ranked")
    result = install_box(
        _spec("ranked"), artifacts_dir=str(tmp_path), compile_result=cr,
        provider_factory=fake_provider_factory, init_kind="none",
        admin_token="tok", log=lambda *a: None,
    )
    assert result["ok"] is True
    assert result["mode"] == "ranked"
    placed = {os.path.basename(p) for p in result["files"]}
    assert RUBRIC_BASENAME not in placed
    assert "agent.pyz" in placed
    assert result["ranked"]["scenario_uploaded"] is True
    assert result["ranked"]["enrollment_token"] == "STUB-TOKEN-123"


def test_install_ranked_agent_config_has_token(tmp_path, fake_provider_factory, monkeypatch):
    from boxbuilder import engine as eng_mod
    monkeypatch.setattr(eng_mod, "upload_scenario", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(eng_mod, "mint_enrollment_token", lambda *a, **k: "TOK-XYZ")
    cr = _compile_result(tmp_path, "ranked")
    install_box(_spec("ranked"), artifacts_dir=str(tmp_path), compile_result=cr,
                provider_factory=fake_provider_factory, init_kind="none",
                admin_token="tok", log=lambda *a: None)
    cfg = json.loads((tmp_path / "artifacts" / "agent_config.json").read_text())
    assert cfg["mode"] == "ranked"
    assert cfg["rubric_path"] is None
    assert cfg["identity_path"].endswith("/identity.json")
    assert cfg["checkin_interval_s"] == 60
    assert cfg["enrollment_token"] == "TOK-XYZ"


def test_install_reads_state_when_no_compile_result(tmp_path, fake_provider_factory):
    cr = _compile_result(tmp_path, "honor")
    (tmp_path / "build-state.json").write_text(json.dumps(cr))
    result = install_box(
        _spec("honor"), artifacts_dir=str(tmp_path),
        provider_factory=fake_provider_factory, init_kind="none", log=lambda *a: None,
    )
    assert result["ok"] is True


def test_install_requires_provider(tmp_path):
    cr = _compile_result(tmp_path, "honor")
    spec = _spec("honor")
    spec.provider = {}
    with pytest.raises(ValueError, match="provider"):
        install_box(spec, artifacts_dir=str(tmp_path), compile_result=cr,
                    init_kind="none", log=lambda *a: None)


def test_install_chowns_install_dir_for_non_root_user(tmp_path, fake_provider_factory,
                                                      fake_provider):
    """The install dir is created root-owned (sudo mkdir); for a non-root SSH
    user it must be chown'd to that user so the SFTP puts succeed. This is the
    fix for the EACCES failure that otherwise breaks the documented `user: ubuntu`
    flow."""
    cr = _compile_result(tmp_path, "honor")
    result = install_box(
        _spec("honor"), artifacts_dir=str(tmp_path), compile_result=cr,
        provider_factory=fake_provider_factory, init_kind="none", log=lambda *a: None,
    )
    assert result["ok"] is True
    handle = fake_provider.last_handle
    assert any("id -u" in c and "id -g" in c for c in handle.runs)
    assert any(f"chown 1000:1000 {INSTALL_DIR}" in c for c in handle.runs)


def test_install_skips_chown_when_root_user(tmp_path, fake_provider_factory, fake_provider):
    """A root SSH user already owns the install dir; no uid:gid handover chown
    is issued. The post-install seal (chown root + chmod 700) still runs --
    it is unconditional, not part of the handover."""
    cr = _compile_result(tmp_path, "honor")
    spec = _spec("honor")
    spec.provider = {"name": "fake", "host": "192.0.2.99", "user": "root", "password": "p"}
    result = install_box(
        spec, artifacts_dir=str(tmp_path), compile_result=cr,
        provider_factory=fake_provider_factory, init_kind="none", log=lambda *a: None,
    )
    assert result["ok"] is True
    handle = fake_provider.last_handle
    assert not any("chown 1000:1000" in c for c in handle.runs)
    assert any(f"chmod 700 {INSTALL_DIR}" in c for c in handle.runs)


def test_install_ranked_requires_admin_token(tmp_path, fake_provider_factory, monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_ADMIN_TOKEN", raising=False)
    cr = _compile_result(tmp_path, "ranked")
    with pytest.raises(eng_mod.EngineError, match="admin token"):
        install_box(_spec("ranked"), artifacts_dir=str(tmp_path), compile_result=cr,
                    provider_factory=fake_provider_factory, init_kind="none",
                    admin_token=None, log=lambda *a: None)


def test_reinstall_clears_stale_files_even_for_root(tmp_path, fake_provider_factory,
                                                     fake_provider):
    """Cleanup must run for root SSH installs too: an honor->ranked reinstall
    would otherwise leave .score.dat (the answer key) on a ranked box."""
    cr = _compile_result(tmp_path, "honor")
    spec = _spec("honor")
    spec.provider["user"] = "root"
    install_box(spec, artifacts_dir=str(tmp_path), compile_result=cr,
                provider_factory=fake_provider_factory, init_kind="none",
                log=lambda *a: None)
    handle = fake_provider.last_handle
    assert any(f"find {INSTALL_DIR} -mindepth 1 -delete" in c for c in handle.runs)


def test_install_competition_leaves_the_agent_stopped(tmp_path, fake_provider_factory,
                                                      fake_provider):
    """The player's `huitz join` starts the unit; install must not."""
    cr = _compile_result(tmp_path, "ranked")
    result = install_box(
        _spec("ranked"), artifacts_dir=str(tmp_path), compile_result=cr,
        provider_factory=fake_provider_factory, init_kind="systemd",
        competition_mode=True, log=lambda *a: None,
    )
    assert result["ok"] is True
    assert result["ranked"]["competition_mode"] is True
    assert fake_provider.last_handle.init_start_agent is False


def test_install_ranked_starts_the_agent(tmp_path, fake_provider_factory,
                                         fake_provider, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_ADMIN_TOKEN", "t")
    monkeypatch.setattr(eng_mod, "upload_scenario", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(eng_mod, "mint_enrollment_token", lambda *a, **k: "tok")
    cr = _compile_result(tmp_path, "ranked")
    result = install_box(
        _spec("ranked"), artifacts_dir=str(tmp_path), compile_result=cr,
        provider_factory=fake_provider_factory, init_kind="systemd",
        log=lambda *a: None,
    )
    assert result["ok"] is True
    assert fake_provider.last_handle.init_start_agent is True
