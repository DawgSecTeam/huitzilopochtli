"""Verification tests for #31/#33: non-finite window_s (NaN/Infinity) must be
rejected by the engine's scenario-record validation.

The redteam merge moved _validate_adversary_pool out of engine/server.py into
common.adversary.validate_adversary_pool (with math.isfinite checks), wired
into engine.scenario.validate_scenario_record -- which guards both the admin
upload path (engine/routes/api.py) and the load path
(engine.scenario.parse_stored_record, so a bad record already in the DB cannot
reach the scheduler). These tests lock that in through the engine entry point.
"""
import pytest

from common.schema import SCHEMA_VERSION
from engine.scenario import validate_scenario_record


def _rubric():
    return {
        "schema_version": SCHEMA_VERSION,
        "scenario_name": "demo",
        "scenario_version": 1,
        "entries": [],
    }


def _adversary(window_s):
    return {
        "events": [{
            "id": "e1",
            "action": "kill_service",
            "window_s": window_s,
            "params": {"service": "ssh"},
        }],
    }


@pytest.mark.parametrize("window_s", [
    [float("nan"), 10.0],
    [0.0, float("nan")],
    [0.0, float("inf")],
    [float("-inf"), 10.0],
    [float("inf"), float("inf")],
])
def test_non_finite_window_s_rejected(window_s):
    errors = validate_scenario_record(_rubric(), _adversary(window_s))
    assert any("window_s" in e and "finite" in e for e in errors), errors


def test_finite_window_s_accepted():
    assert validate_scenario_record(_rubric(), _adversary([0.0, 10.0])) == []


def test_bool_window_s_rejected():
    errors = validate_scenario_record(_rubric(), _adversary([True, 10.0]))
    assert any("window_s" in e for e in errors), errors
