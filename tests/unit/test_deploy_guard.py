"""The deploy pre-flight is a report, not a gate: reloading the engine over
live competitions is supported (the stop drains in-flight work — see
engine/server.py), so nothing here may refuse a deploy."""
import json

from engine.deploy import guard


def _payload(live=2, drain_aware=True, names=("Demo", "Demo Two")):
    body = {"live": live, "live_competitions": [
        {"slug": n.lower().replace(" ", "-"), "name": n} for n in names]}
    if drain_aware:
        body["graceful_stop"] = True
    return json.dumps(body)


def test_no_live_competition_is_silent():
    assert guard.main(["guard", json.dumps({"live": 0})]) == 0


def test_live_competition_does_not_refuse_the_deploy(capsys):
    assert guard.main(["guard", _payload()]) == 0
    err = capsys.readouterr().err
    assert "drains" in err and "WARNING" not in err


def test_names_are_reported_not_refused(capsys):
    assert guard.main(["guard", _payload()]) == 0
    err = capsys.readouterr().err
    assert "Demo" in err and "Demo Two" in err


def test_many_live_competitions_are_bounded(capsys):
    payload = _payload(live=9, names=tuple(f"Comp {i}" for i in range(9)))
    assert guard.main(["guard", payload]) == 0
    err = capsys.readouterr().err
    assert "+4 more" in err


def test_drain_unaware_engine_warns_loudly(capsys):
    # The one case that still costs something: an older binary being restarted
    # by the newer procedure. Reported, never refused.
    assert guard.main(["guard", _payload(drain_aware=False)]) == 0
    err = capsys.readouterr().err
    assert err.startswith("WARNING") and "predates graceful reload" in err


def test_force_override_is_gone():
    # HUITZ_DEPLOY_FORCE existed only to bypass the refusal; there is nothing
    # left to bypass, so the variable must not be read.
    with open(guard.__file__, encoding="utf-8") as fh:
        source = fh.read()
    assert "HUITZ_DEPLOY_FORCE" not in source


def test_malformed_health_reads_as_zero():
    assert guard.live_count("not json") == 0
    assert guard.live_count(None) == 0
    assert guard.live_names("not json") == []
    assert guard.drain_aware("not json") is False
    assert guard.drain_aware(None) is False


def test_health_without_graceful_stop_is_not_drain_aware():
    assert guard.drain_aware(_payload(drain_aware=False)) is False
    assert guard.drain_aware(_payload()) is True
