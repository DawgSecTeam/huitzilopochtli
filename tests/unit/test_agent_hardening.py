"""Tests for the hardening pass:
fail-closed manifest verification, identity-file validation, collector
timeout classification, enrollment marker semantics, ranked-loop resilience,
next_checkin_s cadence, rubric matcher-tag validation, schema/agent version
enforcement, and SLA DOWN->UP crediting.
"""
import base64
import json
from unittest.mock import patch

import pytest

import agent.runtime as runtime
from agent.manifest import load_manifest
import agent.identity
from common.canon import canonicalize
from common.crypto import signing
from common.schema import SCHEMA_VERSION


@pytest.fixture()
def keypair():
    priv, pub = signing.keypair()
    return priv, pub


def _signed_manifest(priv, tmp_path, **overrides):
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "scenario_name": "sc",
        "scenario_version": 1,
        "mode": "honor",
        "hosts": [],
        "checks": [],
    }
    manifest.update(overrides)
    sig = signing.sign(priv, canonicalize(manifest))
    manifest["_signature"] = base64.b64encode(sig).decode("ascii")
    path = tmp_path / "manifest.signed.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return str(path)


def _key_file(pub, tmp_path):
    path = tmp_path / "authoring_public_key.b64"
    path.write_text(base64.b64encode(pub).decode("ascii"), encoding="utf-8")
    return str(path)


def test_load_manifest_fails_closed_without_key(tmp_path, keypair):
    priv, pub = keypair
    path = _signed_manifest(priv, tmp_path)
    with pytest.raises(ValueError, match="UNVERIFIED"):
        load_manifest(path, None)


def test_load_manifest_allows_unsigned_opt_out(tmp_path, keypair, capsys):
    priv, pub = keypair
    path = _signed_manifest(priv, tmp_path)
    manifest = load_manifest(path, None, allow_unsigned=True)
    assert manifest.scenario_name == "sc"
    assert "SKIPPED" in capsys.readouterr().err


def test_load_manifest_verifies_signature(tmp_path, keypair):
    priv, pub = keypair
    path = _signed_manifest(priv, tmp_path)
    manifest = load_manifest(path, _key_file(pub, tmp_path))
    assert manifest.scenario_name == "sc"


def test_load_manifest_rejects_tampered_body(tmp_path, keypair):
    priv, pub = keypair
    path = _signed_manifest(priv, tmp_path, scenario_name="original")
    data = json.loads(open(path).read())
    data["scenario_name"] = "evil"
    open(path, "w").write(json.dumps(data))
    with pytest.raises(ValueError, match="FAILED signature verification"):
        load_manifest(path, _key_file(pub, tmp_path))


def test_load_manifest_rejects_malformed_base64_signature(tmp_path, keypair):
    priv, pub = keypair
    path = _signed_manifest(priv, tmp_path)
    data = json.loads(open(path).read())
    data["_signature"] = "!!!not-base64!!!"
    open(path, "w").write(json.dumps(data))
    with pytest.raises(ValueError):
        load_manifest(path, _key_file(pub, tmp_path))


def _identity_file(tmp_path, priv=None, pub=None, box_id="box-1", last_seq=0):
    if priv is None:
        priv, pub0 = signing.keypair()
    if pub is None:
        pub = signing.public_key_from_private(priv) if priv else b"x" * 32
    data = {
        "box_id": box_id,
        "private_key": base64.b64encode(priv).decode("ascii"),
        "public_key": base64.b64encode(pub).decode("ascii"),
        "last_seq": last_seq,
    }
    path = tmp_path / "identity.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_identity_load_accepts_consistent_file(tmp_path):
    priv, pub = signing.keypair()
    path = _identity_file(tmp_path, priv, pub)
    ident = agent.identity.load_or_create(path)
    assert ident.box_id == "box-1"
    assert ident.last_seq == 0


def test_identity_load_rejects_key_mismatch(tmp_path):
    priv, pub = signing.keypair()
    _priv2, pub2 = signing.keypair()
    path = _identity_file(tmp_path, priv, pub2)
    with pytest.raises(ValueError, match="does not match the private key"):
        agent.identity.load_or_create(path)


def test_identity_load_rejects_bad_length_keys(tmp_path):
    priv, _pub = signing.keypair()
    short = b"x" * 16
    path = _identity_file(tmp_path, priv, short)
    with pytest.raises(ValueError, match="malformed key material"):
        agent.identity.load_or_create(path)


def test_identity_load_rejects_bad_last_seq(tmp_path):
    priv, pub = signing.keypair()
    path = _identity_file(tmp_path, priv, pub, last_seq=-1)
    with pytest.raises(ValueError, match="malformed"):
        agent.identity.load_or_create(path)


def test_collector_discards_result_of_check_that_finishes_after_own_timeout():
    import agent.collector as collector
    import time
    from common.schema import CheckSpec, Category, CollectorStatus, Evidence

    class SlowCheck:
        def collect(self, spec, ctx):
            time.sleep(0.2)
            return Evidence(
                check_id=spec.id, check_type=spec.type, host_id=spec.host_id,
                status=CollectorStatus.OK, raw={"ok": True}, reason="done",
                collected_monotonic=time.monotonic(), collected_wall_claim=time.time(),
            )

    spec = CheckSpec(id="c1", type="_slow", category=Category.VULN, host_id="h",
                     collect_params={}, display_title="t", display_max_points=1,
                     timeout_s=0.05)
    with patch.dict(collector.CHECKS, {"_slow": SlowCheck}):
        results = collector.run_all([spec], ctx=None)
    assert len(results) == 1
    assert results[0].status == CollectorStatus.TIMEOUT


class _FakeConfig:
    def __init__(self, tmp_path, token="tok"):
        self.identity_path = str(tmp_path / "identity.json")
        self.enrollment_token = token


class _FakeManifest:
    engine_url = "http://engine.example"
    scenario_name = "sc"
    scenario_version = 1


def test_ensure_enrolled_does_not_write_marker_on_consumed_409(tmp_path, monkeypatch):
    def _consumed(*a, **k):
        raise agent.identity.EnrollmentTokenConsumed("token already consumed")

    monkeypatch.setattr(agent.identity, "enroll", _consumed)
    config = _FakeConfig(tmp_path)
    identity = agent.identity.Identity(
        box_id="b", private_key=b"x" * 32, public_key=b"y" * 32, last_seq=0)

    confirmed = runtime._ensure_enrolled(config, _FakeManifest(), identity)

    assert confirmed is False
    import os
    assert not os.path.exists(runtime._enrolled_marker_path(config.identity_path))


def test_ensure_enrolled_reports_fresh_enrollment(tmp_path, monkeypatch):
    monkeypatch.setattr(agent.identity, "enroll", lambda *a, **k: {})
    config = _FakeConfig(tmp_path)
    identity = agent.identity.Identity(
        box_id="b", private_key=b"x" * 32, public_key=b"y" * 32, last_seq=0)

    assert runtime._ensure_enrolled(config, _FakeManifest(), identity) is True
    import os
    assert not os.path.exists(runtime._enrolled_marker_path(config.identity_path))


def test_marker_written_after_confirmed_checkin(tmp_path, monkeypatch):
    import os
    config = _FakeConfig(tmp_path)
    runtime._mark_enrolled(config.identity_path)
    assert os.path.exists(runtime._enrolled_marker_path(config.identity_path))
    runtime._mark_enrolled(config.identity_path)


class _FakeResponse:
    def __init__(self, directives=(), next_checkin_s=None, server_time=0.0):
        from common.schema import ScoreBreakdown
        self.score = ScoreBreakdown(
            scenario_name="sc", scenario_version=1, total=0,
            results=[], sla_status=[], computed_at=0.0)
        self.directives = list(directives)
        self.next_checkin_s = next_checkin_s
        self.server_time = server_time


class _FakeDirective:
    def __init__(self, action):
        self.event_id = "e1"
        self.action = action


class _FakeClient:
    calls = 0

    def __init__(self, *a, **k):
        pass

    def checkin(self, bundle):
        type(self).calls += 1
        return _FakeResponse(
            directives=[_FakeDirective(action="not_a_real_action")],
            next_checkin_s=123,
        )


class _StopLoop(Exception):
    pass


def test_ranked_loop_survives_bad_directive_and_honors_next_checkin_s(
        tmp_path, monkeypatch):
    """A malformed directive must not kill the loop (§9.1), and the engine's
    next_checkin_s must drive the sleep interval."""
    from common.schema import Mode

    config = _FakeConfig(tmp_path)
    config.report_path = str(tmp_path / "report.html")
    config.checkin_interval_s = 7
    config.mode = Mode.RANKED
    manifest = _FakeManifest()
    manifest.checks = []
    manifest.theme = None

    sleeps = []

    def _fake_sleep(s):
        sleeps.append(s)
        if len(sleeps) >= 2:
            raise _StopLoop

    monkeypatch.setattr(runtime.agent.transport, "TransportClient", _FakeClient)
    monkeypatch.setattr(runtime.time, "sleep", _fake_sleep)
    monkeypatch.setattr(runtime.agent.collector, "run_all", lambda checks, ctx: [])
    monkeypatch.setattr("agent.runtime._ensure_enrolled", lambda *a: False)

    identity = agent.identity.Identity(
        box_id="b", private_key=b"x" * 32, public_key=b"y" * 32, last_seq=0)
    monkeypatch.setattr(runtime.agent.identity, "load_or_create",
                        lambda path: identity)

    with pytest.raises(_StopLoop):
        runtime.run_ranked(config, manifest, ctx=None)

    assert 123 <= sleeps[0] <= 128
    assert (tmp_path / "report.html").exists()


def test_ranked_loop_ignores_non_finite_next_checkin_s(tmp_path, monkeypatch):
    """#165/#111: Python's json.loads accepts Infinity/NaN literals, so a
    malicious or broken engine can send next_checkin_s=Infinity. It must
    not reach time.sleep() (OverflowError) — the loop falls back to the
    configured checkin interval."""
    import math

    from common.schema import Mode

    config = _FakeConfig(tmp_path)
    config.report_path = str(tmp_path / "report.html")
    config.checkin_interval_s = 7
    config.mode = Mode.RANKED
    manifest = _FakeManifest()
    manifest.checks = []
    manifest.theme = None

    class _InfClient:
        def __init__(self, *a, **k):
            pass

        def checkin(self, bundle):
            return _FakeResponse(directives=[],
                                 next_checkin_s=float("inf"))

    sleeps = []

    def _fake_sleep(s):
        sleeps.append(s)
        if len(sleeps) >= 2:
            raise _StopLoop

    monkeypatch.setattr(runtime.agent.transport, "TransportClient", _InfClient)
    monkeypatch.setattr(runtime.time, "sleep", _fake_sleep)
    monkeypatch.setattr(runtime.agent.collector, "run_all", lambda checks, ctx: [])
    monkeypatch.setattr("agent.runtime._ensure_enrolled", lambda *a: False)

    identity = agent.identity.Identity(
        box_id="b", private_key=b"x" * 32, public_key=b"y" * 32, last_seq=0)
    monkeypatch.setattr(runtime.agent.identity, "load_or_create",
                        lambda path: identity)

    with pytest.raises(_StopLoop):
        runtime.run_ranked(config, manifest, ctx=None)

    assert len(sleeps) == 2
    for s in sleeps:
        assert math.isfinite(s), f"non-finite sleep interval: {s!r}"
        assert 7 <= s <= 8.1  # configured 7 s interval + bounded jitter


def test_run_over_response_is_rendered_before_exit(tmp_path, monkeypatch):
    """The run-over response must be published, not dropped: its frozen score
    carries the forensics results — including 'answered — not correct' — that
    every earlier render predated. The loop then exits without sleeping."""
    import json as _json

    from common.schema import (
        Category, CheckResult, CheckSpec, CollectorStatus, Evidence,
        ForensicsQuestion, Manifest, Mode, ScoreBreakdown,
    )

    config = _FakeConfig(tmp_path)
    config.report_path = str(tmp_path / "report.html")
    config.checkin_interval_s = 60
    config.mode = Mode.RANKED
    manifest = Manifest(
        schema_version=1, scenario_name="sc", scenario_version=1,
        mode=Mode.RANKED, engine_url="http://127.0.0.1:1",
        hosts=["localhost"], theme=None,
        checks=[CheckSpec(id="f1", type="forensics_answer",
                          category=Category.VULN, host_id="localhost",
                          collect_params={"ordinal": 1, "path": "x"},
                          display_title="q", display_max_points=5)],
        forensics=[ForensicsQuestion(id="f1", question="q?", max_points=5)],
    )

    class _OverResponse(_FakeResponse):
        def __init__(self):
            super().__init__(next_checkin_s=60)
            self.score = ScoreBreakdown(
                scenario_name="sc", scenario_version=1, total=0,
                results=[CheckResult(check_id="f1", category=Category.VULN,
                                     awarded_points=0, passed=False,
                                     reason="answer 'x' is not correct")],
                sla_status=[], computed_at=0.0)
            self.run_status = "ended"
            self.player_name = None

    class _OverClient:
        def __init__(self, *a, **k):
            pass

        def checkin(self, bundle):
            return _OverResponse()

    def _fail_sleep(s):
        raise AssertionError("must not sleep once the run is over")

    evidence = [Evidence(check_id="f1", check_type="forensics_answer",
                         host_id="localhost", status=CollectorStatus.OK,
                         raw={"answer": "x"}, reason="answer recorded for Q1",
                         collected_monotonic=0.0, collected_wall_claim=0.0)]
    monkeypatch.setattr(runtime.agent.transport, "TransportClient", _OverClient)
    monkeypatch.setattr(runtime.time, "sleep", _fail_sleep)
    monkeypatch.setattr(runtime.agent.collector, "run_all",
                        lambda checks, ctx: evidence)
    monkeypatch.setattr("agent.runtime._ensure_enrolled", lambda *a: False)
    identity = agent.identity.Identity(
        box_id="b", private_key=b"x" * 32, public_key=b"y" * 32, last_seq=0)
    monkeypatch.setattr(runtime.agent.identity, "load_or_create",
                        lambda path: identity)

    runtime.run_ranked(config, manifest, ctx=None)

    snap = _json.loads((tmp_path / "report.json").read_text())
    assert snap["mode"] == "ranked"
    [f] = snap["forensics"]
    assert f["submitted"] is True and f["graded"] is True
    assert f["answered"] is False
    assert any(r["check_id"] == "f1" and r["passed"] is False
               for r in snap["results"])


def _mk_bundle():
    from common.schema import Bundle
    return Bundle(
        box_id="b", seq=8, boot_id="boot", agent_version="0.1.0",
        scenario_name="sc", scenario_version=1, evidence=[],
        created_wall_claim=0.0,
    )


def _queued_line():
    import dataclasses
    from common.canon import canonicalize as c
    return c(dataclasses.asdict(_mk_bundle())).decode("utf-8")


class _FakeIdent:
    box_id = "b"
    private_key = b"x" * 32
    public_key = b"y" * 32
    last_seq = 0


def test_parse_failure_of_new_bundle_not_queued(tmp_path):
    from agent.transport import TransportClient, _ResponseParseFailure

    client = TransportClient("http://engine.example", _FakeIdent(),
                             queue_path=str(tmp_path / "q"))
    with patch.object(client, "_send_canonical",
                      side_effect=_ResponseParseFailure("bad body")):
        result = client.checkin(_mk_bundle())
    assert result is None
    assert not (tmp_path / "q").exists()


def test_flush_response_from_queued_bundle_is_returned(tmp_path):
    """The response to a successfully flushed QUEUED bundle is authoritative:
    it is returned when the new bundle itself can't be sent (network down)."""
    from agent.transport import TransportClient, _NetworkFailure

    q = tmp_path / "q"
    q.write_text(_queued_line())
    client = TransportClient("http://engine.example", _FakeIdent(), queue_path=str(q))

    responses = iter([_FakeResponse(next_checkin_s=123), _NetworkFailure("down")])

    def _send(_bytes):
        r = next(responses)
        if isinstance(r, _NetworkFailure):
            raise r
        return r

    with patch.object(client, "_send_canonical", side_effect=_send):
        result = client.checkin(_mk_bundle())
    assert result is not None
    assert result.next_checkin_s == 123


def test_validate_rubric_rejects_unknown_matcher_tag():
    from common.schema import validate_rubric
    rubric = {
        "schema_version": 1, "scenario_name": "sc", "scenario_version": 1,
        "entries": [
            {"check_id": "c1", "category": "vuln", "points": 5,
             "matcher": {"tag": "no_such_tag", "field": "x", "value": 1}},
        ],
    }
    errors = validate_rubric(rubric)
    assert any("unknown tag" in e for e in errors)


def test_validate_rubric_rejects_ambiguous_shorthand_matcher():
    from common.schema import validate_rubric
    rubric = {
        "schema_version": 1, "scenario_name": "sc", "scenario_version": 1,
        "entries": [
            {"check_id": "c1", "category": "vuln", "points": 5,
             "matcher": {"equals": "no", "contains": "x"}},
        ],
    }
    errors = validate_rubric(rubric)
    assert any("ambiguous" in e for e in errors)


def test_validate_rubric_accepts_resolvable_shorthand_matcher():
    from common.schema import validate_rubric
    rubric = {
        "schema_version": 1, "scenario_name": "sc", "scenario_version": 1,
        "entries": [
            {"check_id": "c1", "category": "vuln", "points": 5,
             "matcher": {"equals": "no"}},
        ],
    }
    assert validate_rubric(rubric) == []


def test_validate_rubric_rejects_sign_inconsistency():
    from common.schema import validate_rubric
    base = {"schema_version": 1, "scenario_name": "sc", "scenario_version": 1}
    bad_vuln = dict(base, entries=[
        {"check_id": "c1", "category": "vuln", "points": -5, "matcher": {"equals": "x"}}])
    bad_penalty = dict(base, entries=[
        {"check_id": "c2", "category": "penalty", "points": 5, "matcher": {"equals": "x"}}])
    assert any("vuln" in e for e in validate_rubric(bad_vuln))
    assert any("penalty" in e for e in validate_rubric(bad_penalty))


def test_handle_checkin_rejects_incompatible_schema_version():
    from unittest.mock import MagicMock
    from engine.checkin import CheckinError, handle_checkin
    from common.schema import Bundle, Rubric

    store = MagicMock()
    store.get_box.return_value = MagicMock(
        public_key=base64.b64encode(b"y" * 32).decode(),
        scenario_name="sc", scenario_version=1, last_seq=0, t0=None)
    bundle = Bundle(
        box_id="b", seq=1, boot_id="boot", agent_version="0.1.0",
        scenario_name="sc", scenario_version=1, evidence=[],
        created_wall_claim=0.0, schema_version=SCHEMA_VERSION + 1)
    with pytest.raises(CheckinError) as e:
        handle_checkin(store, bundle, b"sig",
                       Rubric(schema_version=1, scenario_name="sc",
                              scenario_version=1, entries=[]),
                       b"secret", [])
    assert "schema_version" in e.value.message


def test_handle_checkin_rejects_incompatible_agent_major_version():
    from unittest.mock import MagicMock
    from engine.checkin import CheckinError, handle_checkin
    from common.schema import Bundle, Rubric

    store = MagicMock()
    store.get_box.return_value = MagicMock(
        public_key=base64.b64encode(b"y" * 32).decode(),
        scenario_name="sc", scenario_version=1, last_seq=0, t0=None)
    bundle = Bundle(
        box_id="b", seq=1, boot_id="boot", agent_version="999.0.0",
        scenario_name="sc", scenario_version=1, evidence=[],
        created_wall_claim=0.0)
    with pytest.raises(CheckinError) as e:
        handle_checkin(store, bundle, b"sig",
                       Rubric(schema_version=1, scenario_name="sc",
                              scenario_version=1, entries=[]),
                       b"secret", [])
    assert "agent_version" in e.value.message


def _sla_store(tmp_path):
    from engine.store import Store
    return Store(str(tmp_path / "engine.db"))


def test_sla_no_credit_for_down_window_on_transition_to_up(tmp_path):
    from common.schema import SlaParams
    from engine import sla

    store = _sla_store(tmp_path)
    params = SlaParams(interval_s=10, points_per_interval=1,
                       hysteresis_fail_n=1, hysteresis_ok_n=1)
    sla.update_sla(store, "b", "c", params, True, 0.0)
    rec = sla.update_sla(store, "b", "c", params, False, 100.0)
    assert rec.state == "DOWN"
    assert rec.accrued_points == 0
    rec = sla.update_sla(store, "b", "c", params, True, 110.0)
    assert rec.state == "UP"
    assert rec.accrued_points == 0
    rec = sla.update_sla(store, "b", "c", params, True, 130.0)
    assert rec.accrued_points == 2


def _rubric_dict():
    return {
        "schema_version": SCHEMA_VERSION,
        "scenario_name": "rubric-loader",
        "scenario_version": 3,
        "entries": [],
    }


class _RubricPathOnlyConfig:
    """_load_rubric only touches config.rubric_path."""

    def __init__(self, rubric_path):
        self.rubric_path = rubric_path


def test_load_rubric_decodes_obfuscated_rubric(tmp_path):
    from common import rubric_codec
    path = tmp_path / ".score.rubric"
    path.write_bytes(rubric_codec.encode_rubric(_rubric_dict()))
    rubric = runtime._load_rubric(_RubricPathOnlyConfig(str(path)))
    assert rubric.scenario_name == "rubric-loader"
    assert rubric.scenario_version == 3


def test_load_rubric_accepts_plain_json(tmp_path):
    path = tmp_path / "rubric.json"
    path.write_text(json.dumps(_rubric_dict()), encoding="utf-8")
    rubric = runtime._load_rubric(_RubricPathOnlyConfig(str(path)))
    assert rubric.scenario_name == "rubric-loader"


def _assert_actionable(excinfo, path):
    msg = str(excinfo.value)
    assert str(path) in msg
    assert "restore the file or reinstall" in msg


def test_load_rubric_missing_file_raises_actionable(tmp_path):
    path = tmp_path / "gone.rubric"
    with pytest.raises(ValueError) as excinfo:
        runtime._load_rubric(_RubricPathOnlyConfig(str(path)))
    _assert_actionable(excinfo, path)


def test_load_rubric_garbage_blob_raises_actionable(tmp_path):
    path = tmp_path / "rubric.bin"
    path.write_bytes(b"definitely-not-a-rubric")
    with pytest.raises(ValueError) as excinfo:
        runtime._load_rubric(_RubricPathOnlyConfig(str(path)))
    _assert_actionable(excinfo, path)


def test_load_rubric_structurally_bad_json_raises_actionable(tmp_path):
    path = tmp_path / "rubric.json"
    path.write_text(json.dumps({"schema_version": SCHEMA_VERSION}),
                    encoding="utf-8")
    with pytest.raises(ValueError) as excinfo:
        runtime._load_rubric(_RubricPathOnlyConfig(str(path)))
    _assert_actionable(excinfo, path)


def test_honor_grade_fails_fast_before_collection(tmp_path):
    """A missing rubric must abort the grade before the evidence-collection
    pass -- collection is wasted work when the box cannot score at all."""

    def _explode(checks, ctx):
        raise AssertionError("collector must not run when the rubric is gone")

    from common.schema import Manifest, Mode
    config = _RubricPathOnlyConfig(str(tmp_path / "gone.rubric"))
    manifest = Manifest(
        schema_version=SCHEMA_VERSION, scenario_name="rubric-loader",
        scenario_version=1, mode=Mode.HONOR, engine_url=None,
        hosts=[], checks=[],
    )
    with patch("agent.collector.run_all", _explode):
        with pytest.raises(ValueError, match="rubric"):
            runtime.honor_grade(config, manifest, ctx=None)


def _write_agent_config(tmp_path, **overrides):
    data = {
        "mode": "honor",
        "manifest_path": str(tmp_path / "manifest.json"),
        "report_path": str(tmp_path / "report.html"),
        "rubric_path": str(tmp_path / ".score.rubric"),
    }
    data.update(overrides)
    path = tmp_path / "agent_config.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_load_config_honor_requires_rubric_path(tmp_path):
    import agent.config
    config_path = _write_agent_config(tmp_path, rubric_path=None)
    with pytest.raises(ValueError, match="rubric_path"):
        agent.config.load_config(config_path)


def test_load_config_honor_with_rubric_path_loads(tmp_path):
    import agent.config
    config = agent.config.load_config(_write_agent_config(tmp_path))
    assert config.mode.value == "honor"


def test_plain_http_warning_fires_for_non_loopback_only(capsys):
    import types
    from agent.runtime import _warn_if_plain_http

    def m(url):
        return types.SimpleNamespace(engine_url=url)

    _warn_if_plain_http(m("http://192.0.2.5:8080"))
    err = capsys.readouterr().err
    assert "plain HTTP" in err and "192.0.2.5:8080" in err

    _warn_if_plain_http(m("http://127.0.0.1:8080"))
    _warn_if_plain_http(m("http://localhost:8080"))
    _warn_if_plain_http(m("https://ranked.example.com"))
    _warn_if_plain_http(m(None))
    assert capsys.readouterr().err == ""


def test_plain_http_warning_strips_url_credentials(capsys):
    """#170/#132: the warning prints the engine_url to logs; userinfo
    (http://user:pass@host) must be stripped so credentials never land
    in log files."""
    import types
    from agent.runtime import _warn_if_plain_http

    def m(url):
        return types.SimpleNamespace(engine_url=url)

    _warn_if_plain_http(m("http://operator:s3cret@192.0.2.5:8080"))
    err = capsys.readouterr().err
    assert "plain HTTP" in err
    assert "192.0.2.5:8080" in err
    assert "operator" not in err
    assert "s3cret" not in err
    assert "@" not in err


def test_file_regex_boolean_expect_is_an_authoring_error(tmp_path):
    """The YAML 1.1 trap: unquoted `equals: no` compiles to `equals: false`, which never
    matches string evidence like "no" (PermitRootLogin no) and silently scores 0. file_regex
    evidence is always a string, so a boolean there is always this trap;"""
    import yaml as yaml_mod

    import authoring.validate as av

    def validate(check_body):
        text = (
            "scenario:\n  name: t\n  version: 1\n  mode: honor\n"
            "  hosts: [localhost]\nchecks:\n  - id: c1\n" + check_body
        )
        return av.validate_scenario_yaml(yaml_mod.safe_load(text), "t.yaml")

    bad = (
        "    type: file_regex\n"
        "    category: vuln\n"
        "    host_id: localhost\n"
        "    display: d\n"
        "    max_points: 10\n"
        "    collect: {path: /x, extract: 'PermitRootLogin (\\w+)'}\n"
        "    expect:\n"
        "      equals: no\n"
        "      points: 10\n"
    )
    errs = validate(bad)
    assert any("boolean" in e and "expect.equals" in e for e in errs), errs

    quoted = bad.replace("equals: no", "equals: 'no'")
    assert validate(quoted) == []

    perm = (
        "    type: permission\n"
        "    category: vuln\n"
        "    host_id: localhost\n"
        "    display: d\n"
        "    max_points: 10\n"
        "    collect: {path: /x}\n"
        "    expect:\n"
        "      equals: false\n"
        "      field: exists\n"
        "      points: 10\n"
    )
    assert validate(perm) == []


def test_plain_http_warning_is_printed_once_per_box(tmp_path, capsys):
    """Still worth saying once (the transport is forgeable on-path), but a
    long-lived ranked loop restarts often enough that repeating it every run
    buries the lines that matter."""
    import types

    from agent.runtime import _warn_if_plain_http

    marker = str(tmp_path / "identity.json.warned-plain-http")
    manifest = types.SimpleNamespace(engine_url="http://192.0.2.5:8080")
    _warn_if_plain_http(manifest)
    _warn_if_plain_http(manifest, marker)
    _warn_if_plain_http(manifest, marker)
    assert capsys.readouterr().err.count("plain HTTP") == 2
