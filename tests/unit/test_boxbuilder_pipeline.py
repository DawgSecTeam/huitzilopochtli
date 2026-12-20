"""Unit tests for boxbuilder.pipeline step functions that need no real
provider, nakon, or engine (fakes only)."""
from types import SimpleNamespace

import pytest

from boxbuilder.pipeline import plant_box
from boxbuilder.spec import BoxSpec

SCENARIO = {
    "scenario": {"name": "Demo", "version": 1, "mode": "honor", "hosts": ["localhost"]},
    "checks": [],
}


def _spec(nakon_config, provider_cfg=None):
    return BoxSpec(
        scenario_path="/dev/null", nakon_config_path="/dev/null",
        provider=provider_cfg or {"name": "fake", "host": "h", "user": "u",
                                  "password": "p"},
        base_dir=".",
        scenario=SCENARIO, nakon_config=nakon_config,
    )


class _RecordingProvider:
    """Minimal provider double: start() hands out a handle, stop() records
    it. The handle carries the attrs plant_box reads."""

    def __init__(self):
        self.handle = SimpleNamespace(name="box", addr="192.0.2.1", user="u",
                                      password="p", port=22)
        self.stopped = []

    def start(self, cfg):
        return self.handle

    def stop(self, handle):
        self.stopped.append(handle)


def _factory(provider):
    def factory(name, cfg):
        return provider, provider.start(cfg)
    return factory


def test_plant_stops_provider_handle_when_machine_selection_fails(tmp_path):
    """#148: first_machine_name() ran between _resolve_provider() and the
    try/finally, so a config with no machines raised after the handle was
    started and provider.stop() never ran — leaking the handle."""
    provider = _RecordingProvider()
    spec = _spec({"machines": []})
    with pytest.raises(ValueError, match="no machines"):
        plant_box(spec, artifacts_dir=str(tmp_path),
                  bundle_path=str(tmp_path / "bundle"),
                  provider_factory=_factory(provider), log=lambda *a: None)
    assert provider.stopped == [provider.handle]


def test_plant_stops_provider_handle_when_deploy_fails(tmp_path):
    """Failures later in the step (here: nakon dir unresolvable) must also
    stop the handle — the guarantee #148 extends to the whole step."""
    provider = _RecordingProvider()
    spec = _spec({"machines": [{"id": 1, "name": "web01", "os": "linux",
                                "configurations": []}]})
    with pytest.raises(Exception, match="nakon repo not found"):
        plant_box(spec, artifacts_dir=str(tmp_path),
                  bundle_path=str(tmp_path / "bundle"),
                  nakon_dir=str(tmp_path / "no-such-nakon"),
                  provider_factory=_factory(provider), log=lambda *a: None)
    assert provider.stopped == [provider.handle]
