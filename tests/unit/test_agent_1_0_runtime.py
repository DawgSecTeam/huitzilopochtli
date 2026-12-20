"""1.0 agent runtime contract tests: strict config, cache, lock, TLS classification."""
import json
import os

import pytest

import agent.runtime as runtime
from agent import runlock
from agent.config import load_config
from agent.snapshot import build_snapshot, snapshot_path_for
from common.schema import Manifest, Mode, ScoreBreakdown


def _config(tmp_path, **overrides):
    data = {
        "mode": "honor",
        "manifest_path": str(tmp_path / "manifest.json"),
        "rubric_path": str(tmp_path / "rubric.json"),
        "identity_path": None,
        "report_path": str(tmp_path / "report.html"),
        "checkin_interval_s": None,
    }
    data.update(overrides)
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data))
    return load_config(str(path))


@pytest.mark.parametrize("value", ["false", 1, "yes", []])
def test_config_booleans_must_be_real_booleans(tmp_path, value):
    with pytest.raises(ValueError, match="must be a JSON boolean"):
        _config(tmp_path, allow_unsigned_manifest=value)


def test_config_accepts_real_booleans(tmp_path):
    cfg = _config(tmp_path, allow_unsigned_manifest=True, notifications=False)
    assert cfg.allow_unsigned_manifest is True
    assert cfg.notifications is False


def test_runlock_is_exclusive_and_releases(tmp_path):
    path = str(tmp_path / "grade.lock")
    first = runlock.RunLock(path)
    second = runlock.RunLock(path)
    assert first.acquire() is True
    assert second.acquire() is False
    first.release()
    assert second.acquire() is True
    second.release()


def test_snapshot_write_returns_false_on_unserializable_payload(tmp_path, capsys):
    """#154/#127: a json.dump TypeError (non-JSON value) or ValueError
    (circular reference) must not escape write() — snapshot cosmetics
    never stall a grade (§9.1); it warns, cleans up, returns False."""
    from agent.snapshot import write
    report = str(tmp_path / "report.html")
    assert write(report, {"bad": {1, 2, 3}}) is False  # TypeError: set
    circular = {}
    circular["self"] = circular
    assert write(report, circular) is False            # ValueError: circular
    assert not os.path.exists(snapshot_path_for(report))
    assert not os.path.exists(snapshot_path_for(report) + ".tmp")
    assert "could not write snapshot" in capsys.readouterr().err


def test_cached_ranked_response_survives_restart(tmp_path):
    cfg = _config(tmp_path)
    manifest = Manifest(
        schema_version=1, scenario_name="sc", scenario_version=1,
        mode=Mode.RANKED, engine_url="http://127.0.0.1:9",
        hosts=["localhost"], checks=[],
    )
    score = ScoreBreakdown(
        scenario_name="sc", scenario_version=1, total=42, results=[],
        sla_status=[], computed_at=123.0,
    )
    snap = build_snapshot(score, manifest, mode="ranked", agent_version="1.0.0",
                          delta=None, computed_at=123.0, server_time=123.0,
                          next_checkin_s=60)
    with open(snapshot_path_for(cfg.report_path), "w", encoding="utf-8") as f:
        json.dump(snap, f)
    cached = runtime._cached_ranked_response(cfg, manifest)
    assert cached is not None
    assert cached.score.total == 42
    assert cached.next_checkin_s == 60


def test_cached_ranked_response_rejects_different_scenario(tmp_path):
    cfg = _config(tmp_path)
    manifest = Manifest(
        schema_version=1, scenario_name="sc", scenario_version=1,
        mode=Mode.RANKED, engine_url="http://127.0.0.1:9",
        hosts=["localhost"], checks=[],
    )
    score = ScoreBreakdown(scenario_name="other", scenario_version=1, total=1,
                           results=[], sla_status=[], computed_at=1.0)
    snap = build_snapshot(score, manifest, mode="ranked", agent_version="1.0.0",
                          delta=None, computed_at=1.0, server_time=1.0,
                          next_checkin_s=60)
    with open(snapshot_path_for(cfg.report_path), "w", encoding="utf-8") as f:
        json.dump(snap, f)
    assert runtime._cached_ranked_response(cfg, manifest) is None


def test_ranked_loop_holds_the_box_run_lock(tmp_path, monkeypatch):
    """One ranked loop per box. `schtasks /End` + `/Run` (or a second systemd
    start) can otherwise leave two loops sharing one identity and one seq
    counter; the loser's check-ins come back as PermanentRejection."""
    cfg = _config(tmp_path, mode="ranked",
                  identity_path=str(tmp_path / "identity.json"),
                  checkin_interval_s=60)
    manifest = Manifest(
        schema_version=1, scenario_name="sc", scenario_version=1,
        mode=Mode.RANKED, engine_url="http://127.0.0.1:9",
        hosts=["localhost"], checks=[],
    )
    looped = []
    monkeypatch.setattr("agent.runtime._ranked_loop",
                        lambda *a: looped.append(1))

    held = runlock.RunLock(cfg.identity_path + ".ranked.lock")
    assert held.acquire() is True
    runtime.run_ranked(cfg, manifest, ctx=None)
    assert looped == []

    held.release()
    runtime.run_ranked(cfg, manifest, ctx=None)
    assert looped == [1]


def test_ranked_placeholder_is_published_before_the_first_checkin(tmp_path):
    """A freshly bound box spends minutes in its first collection; without a
    placeholder the player has neither report.html nor report.json and the box
    looks dead. The placeholder is flagged so it is never read as a check-in."""
    cfg = _config(tmp_path, mode="ranked",
                  identity_path=str(tmp_path / "identity.json"),
                  checkin_interval_s=60)
    manifest = Manifest(
        schema_version=1, scenario_name="sc", scenario_version=1,
        mode=Mode.RANKED, engine_url="http://127.0.0.1:9",
        hosts=["localhost"], checks=[],
    )
    runtime._write_ranked_placeholder(cfg, manifest)
    assert os.path.exists(cfg.report_path)
    with open(snapshot_path_for(cfg.report_path), encoding="utf-8") as f:
        snap = json.load(f)
    assert snap["awaiting_engine"] is True
    assert runtime._cached_ranked_response(cfg, manifest) is None


def test_config_takes_the_engine_url_key_without_a_warning(tmp_path, capsys):
    """boxbuilder writes engine_url into every ranked config; the manifest's
    copy is authoritative, so the key is accepted and ignored -- warning about
    it on every run only taught operators to skip the line that matters."""
    cfg = _config(tmp_path, engine_url="http://10.0.0.5:8080")
    assert capsys.readouterr().err == ""
    assert cfg.report_path.endswith("report.html")


def test_config_still_warns_about_genuinely_unknown_keys(tmp_path, capsys):
    _config(tmp_path, engineurl="http://10.0.0.5:8080")
    err = capsys.readouterr().err
    assert "carries keys the agent ignores: engineurl" in err


def test_ranked_loop_exits_when_the_first_checkin_never_lands(tmp_path, monkeypatch):

    import agent.identity
    import agent.transport

    cfg = _config(tmp_path, mode="ranked",
                  identity_path=str(tmp_path / "identity.json"),
                  checkin_interval_s=60)
    manifest = Manifest(
        schema_version=1, scenario_name="sc", scenario_version=1,
        mode=Mode.RANKED, engine_url="http://127.0.0.1:9",
        hosts=["localhost"], checks=[],
    )
    identity = agent.identity.Identity(
        box_id="b", private_key=b"x" * 32, public_key=b"y" * 32, last_seq=0)

    class _Rejecting:
        def __init__(self, *a, **kw):
            pass

        def checkin(self, _bundle):
            raise agent.transport.PermanentRejection("rejected", 400)

    monkeypatch.setattr(agent.identity, "load_or_create", lambda _p: identity)
    monkeypatch.setattr("agent.runtime._ensure_enrolled", lambda *a: False)
    monkeypatch.setattr("agent.runtime._FIRST_CHECKIN_DEADLINE_S", 0.0)
    monkeypatch.setattr("agent.runtime.agent.collector.run_all",
                        lambda checks, ctx: [])
    monkeypatch.setattr(agent.transport, "TransportClient", _Rejecting)

    with pytest.raises(SystemExit):
        runtime.run_ranked(cfg, manifest, ctx=None)


def test_consumed_enrollment_token_is_scrubbed_from_config(tmp_path):
    path = tmp_path / "agent_config.json"
    path.write_text(json.dumps({
        "mode": "ranked", "enrollment_token": "one-time-secret",
        "identity_path": str(tmp_path / "identity.json"), "other": "keep",
    }), encoding="utf-8")
    path.chmod(0o644)
    runtime._scrub_enrollment_token(str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["enrollment_token"] is None
    assert data["other"] == "keep"
    assert path.stat().st_mode & 0o777 == 0o600
