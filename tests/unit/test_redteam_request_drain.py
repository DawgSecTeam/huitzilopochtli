"""Regression for the engine unit's stop-timeout/drain budget contract."""
from pathlib import Path

import pytest

from engine import server as srv


def test_shipped_unit_leaves_room_for_drain_and_teardown():
    unit = Path(__file__).parents[2] / "engine/deploy/huitzilopochtli-engine.service"
    timeout_line = next(
        line for line in unit.read_text(encoding="utf-8").splitlines()
        if line.startswith("TimeoutStopSec=")
    )
    timeout_s = float(timeout_line.split("=", 1)[1].rstrip("s"))
    assert timeout_s == srv._ENGINE_TIMEOUT_STOP_S
    assert srv._MAX_DRAIN_TIMEOUT_S + srv._DRAIN_RESERVE_S <= timeout_s


@pytest.mark.parametrize("configured", ["17.1", "20"])
def test_drain_override_is_capped_to_the_unit_budget(monkeypatch, capsys, configured):
    monkeypatch.setenv("HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", configured)
    assert srv.drain_timeout_s() == srv._MAX_DRAIN_TIMEOUT_S
    warning = capsys.readouterr().err
    assert "DRAIN+3" in warning
    assert "TimeoutStopSec=20" in warning


@pytest.mark.parametrize("configured", ["nan", "NaN", "inf", "-inf", "Infinity", "-Infinity"])
def test_non_finite_drain_override_uses_the_default_with_warning(
        monkeypatch, capsys, configured):
    monkeypatch.setenv("HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", configured)
    assert srv.drain_timeout_s() == srv.DEFAULT_DRAIN_TIMEOUT_S
    warning = capsys.readouterr().err
    assert "not finite" in warning
    assert "using default 5s" in warning


def test_drain_override_at_the_boundary_is_unchanged(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", "17")
    assert srv.drain_timeout_s() == 17.0
