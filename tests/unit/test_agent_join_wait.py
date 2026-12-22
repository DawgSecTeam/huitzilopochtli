"""Failed joins, unjoined wait state, and restart-loop prevention."""
import types
from pathlib import Path

import pytest

import agent.identity as identity_mod
import agent.join as join_mod
import agent.manifest as manifest_mod
import agent.runtime as runtime
from agent import config as config_mod
from common.schema import Manifest, Mode


def _config(tmp_path):
    return types.SimpleNamespace(
        identity_path=str(tmp_path / "identity.json"),
        report_path=str(tmp_path / "report.html"),
        enrollment_token=None,
        checkin_interval_s=60,
        mode=Mode.RANKED,
        manifest_path="manifest.json",
        authoring_public_key_path=None,
        allow_unsigned_manifest=False,
    )


def _manifest():
    return Manifest(
        schema_version=1, scenario_name="sc", scenario_version=1,
        mode=Mode.RANKED, engine_url="http://127.0.0.1:9",
        hosts=["localhost"], checks=[],
    )


def test_failed_join_leaves_no_promoted_identity(tmp_path, monkeypatch):
    config = _config(tmp_path)
    monkeypatch.setattr(config_mod, "load_config", lambda _p: config)
    monkeypatch.setattr(manifest_mod, "load_manifest",
                        lambda *a, **k: _manifest())
    monkeypatch.setattr(join_mod, "_post_join",
                        lambda *a, **k: (_ for _ in ()).throw(
                            join_mod.JoinError("join rejected (403): invalid join code")))
    with pytest.raises(join_mod.JoinError):
        join_mod.join("unused.json", "AB23CD", start_service=False)
    assert not (tmp_path / "identity.json").exists()
    assert not (tmp_path / "identity.json.enrolled").exists()
    assert (tmp_path / "identity.json.pending").exists()


def test_successful_join_promotes_identity_and_atomic_marker(tmp_path, monkeypatch):
    config = _config(tmp_path)
    monkeypatch.setattr(config_mod, "load_config", lambda _p: config)
    monkeypatch.setattr(manifest_mod, "load_manifest",
                        lambda *a, **k: _manifest())
    monkeypatch.setattr(join_mod, "_post_join",
                        lambda *a, **k: {"ok": True, "player_name": "Ada"})
    out = join_mod.join("unused.json", "AB23CD", start_service=False)
    assert out["player_name"] == "Ada"
    assert (tmp_path / "identity.json").exists()
    assert (tmp_path / "identity.json.enrolled").exists()
    assert not (tmp_path / "identity.json.pending").exists()
    loaded = identity_mod.load_or_create(str(tmp_path / "identity.json"))
    assert loaded.box_id


def test_unjoined_ranked_box_waits_instead_of_fatal_loop(tmp_path, monkeypatch):
    config = _config(tmp_path)
    manifest = _manifest()
    identity = identity_mod.new_identity()

    class _Stop(Exception):
        pass

    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        raise _Stop()

    monkeypatch.setattr(runtime.agent.identity, "load_or_create",
                        lambda path: identity)
    monkeypatch.setattr(runtime.time, "sleep", fake_sleep)
    monkeypatch.setattr(runtime, "_warn_if_plain_http", lambda *a, **k: None)
    monkeypatch.setattr(runtime, "_write_ranked_placeholder", lambda *a, **k: None)
    with pytest.raises(_Stop):
        runtime.run_ranked(config, manifest, ctx=None)
    assert sleeps and sleeps[0] >= 60


def test_permanent_enrollment_error_self_disables_with_marker(tmp_path, monkeypatch):
    config = _config(tmp_path)
    config.enrollment_token = "tok"
    manifest = _manifest()
    identity = identity_mod.new_identity()

    def rejected(*a, **k):
        raise identity_mod.EnrollmentRejected("enrollment token expired")

    monkeypatch.setattr(runtime.agent.identity, "load_or_create",
                        lambda path: identity)
    monkeypatch.setattr(runtime.agent.identity, "enroll", rejected)
    monkeypatch.setattr(runtime, "_warn_if_plain_http", lambda *a, **k: None)
    monkeypatch.setattr(runtime, "_write_ranked_placeholder", lambda *a, **k: None)
    with pytest.raises(SystemExit) as exc:
        runtime.run_ranked(config, manifest, ctx=None)
    assert exc.value.code == 0
    assert (tmp_path / "identity.json.needs-operator").exists()


def test_agent_unit_has_start_limit():
    unit = (Path(__file__).resolve().parents[2] / "packaging" /
            "huitzilopochtli-agent.service").read_text(encoding="utf-8")
    assert "StartLimitBurst=" in unit
    assert "StartLimitIntervalSec=" in unit
