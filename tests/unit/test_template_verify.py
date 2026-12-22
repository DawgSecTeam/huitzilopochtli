"""Template-manifest verification registry and engine gate."""
import json

import pytest
import yaml

from common import template_verify as tv
from engine import pool_config, pools, scenario, template_verify
from engine import competition
from engine.store import Store

BOX = """\
scenario:
  name: "Verify Box"
  version: 1
  mode: honor
  hosts: ["localhost"]
checks:
- id: authored-check
  type: command_json
  category: vuln
  display: Sample check
  max_points: 1
  collect: {script: "echo 1"}
  expect: {field: data, equals: 1, points: 1}
ranked:
  engine_url: "http://127.0.0.1:8080"
  pool:
    template_vm_id: "${HUITZILOPOCHTLI_POOL_TEMPLATE_VM_ID}"
    template_vm_access_method: ssh
    template_vm_username: "${HUITZILOPOCHTLI_POOL_TEMPLATE_USER}"
    template_vm_password: "${HUITZILOPOCHTLI_POOL_TEMPLATE_PASSWORD}"
    vm_count: 1
"""


def _attestation_for(expected: dict, *, template=4242) -> dict:
    return {
        "scenario_name": expected["scenario_name"],
        "scenario_version": expected["scenario_version"],
        "mode": "ranked",
        "engine_url": "http://10.67.2.2:8080",
        "manifest_sha256": "a" * 64,
        "manifest_content_sha256": "b" * 64,
        "check_ids_sha256": tv.checks_digest(expected["checks"]),
        "check_count": len(expected["checks"]),
        "verified_by": "test",
    }


def _setup(tmp_path, monkeypatch, *, enforce=False):
    root = tmp_path / "boxes"
    (root / "verify-box").mkdir(parents=True)
    (root / "verify-box" / "scenario.yaml").write_text(BOX, encoding="utf-8")
    pools_file = tmp_path / "pools.yaml"
    pools_file.write_text(yaml.safe_dump({"scenarios": {
        "Verify Box": {
            "template_vm_id": 4242,
            "template_vm_access_method": "ssh",
            "template_vm_username": "u",
            "template_vm_password": "p",
            "vm_count": 1,
        }
    }}), encoding="utf-8")
    monkeypatch.setenv("HUITZILOPOCHTLI_POOLS_FILE", str(pools_file))
    monkeypatch.setenv("HUITZILOPOCHTLI_TEMPLATE_GATE",
                       "enforce" if enforce else "warn")
    monkeypatch.setattr(scenario, "boxes_dir", lambda: str(root))
    scenario._SCAN_CACHE["key"] = None
    scenario._SCAN_CACHE["result"] = (None, ())
    scenario._SCAN_SHAPES.clear()
    return root, pools_file


def test_registry_round_trip_and_malformed(tmp_path):
    path = tmp_path / "pools.yaml"
    path.write_text(yaml.safe_dump({
        "scenarios": {"Demo": {"template_vm_id": 7}},
        "templates": {"7": {"scenario_name": "Demo", "scenario_version": 1,
                            "check_ids_sha256": "x"}},
    }), encoding="utf-8")
    assert pool_config.load_templates(str(path))["7"]["scenario_name"] == "Demo"
    path.write_text(yaml.safe_dump({"templates": ["bad"]}), encoding="utf-8")
    with pytest.raises(pool_config.PoolConfigError):
        pool_config.load_templates(str(path))


def test_check_shape_distinguishes_authored_ids_from_ranked_ids():
    authored = [{"id": "recipe_private", "type": "command_json", "category": "vuln"}]
    ranked = [{"id": "chk-001", "type": "command_json", "category": "vuln"}]
    assert tv.checks_digest(authored) != tv.checks_digest(ranked)
    assert tv.verify_attestation(
        {"scenario_name": "X", "scenario_version": 1, "mode": "ranked",
         "engine_url": "http://e", "manifest_sha256": "a",
         "manifest_content_sha256": "b", "check_ids_sha256": tv.checks_digest(authored)},
        scenario_name="X", scenario_version=1, checks=ranked,
    ), "authored manifest ids must not match a ranked scenario compile"


def test_engine_gate_accepts_matching_attestation_and_rejects_stale(tmp_path,
                                                                    monkeypatch):
    _root, pools_file = _setup(tmp_path, monkeypatch, enforce=True)
    expected = scenario.current_scenario_shape("Verify Box")
    assert expected and expected["scenario_version"] == 1
    # No registry entry yet: enforce refuses.
    problem = template_verify.verification_problem(4242, "Verify Box", 1)
    assert "no verification record" in problem

    data = yaml.safe_load(pools_file.read_text(encoding="utf-8"))
    data["templates"] = {"4242": _attestation_for(expected)}
    pools_file.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert template_verify.verification_problem(4242, "Verify Box", 1) == ""

    data["templates"]["4242"]["check_ids_sha256"] = tv.checks_digest(
        [{"id": "recipe_private", "type": "command_json", "category": "vuln"}])
    pools_file.write_text(yaml.safe_dump(data), encoding="utf-8")
    problem = template_verify.verification_problem(4242, "Verify Box", 1)
    assert "check ids/types" in problem


def test_start_gate_enforces_registry_when_configured(tmp_path, monkeypatch):
    _root, pools_file = _setup(tmp_path, monkeypatch, enforce=True)
    store = Store(str(tmp_path / "e.db"))
    spec = {"template_vm_id": 4242, "template_vm_access_method": "ssh",
            "template_vm_username": "u", "template_vm_password": "p"}
    store.save_scenario("Verify Box", 1, json.dumps({
        "scenario_name": "Verify Box", "scenario_version": 1, "entries": [],
    }), json.dumps({"events": []}), "[]", json.dumps(spec))
    comp = competition.create_competition(
        store, slug="verify", name="Verify", scenario_name="Verify Box",
        scenario_version=1, max_players=2, duration_s=600)
    reason = pools.start_template_blocker(store, comp)
    assert reason and "Template verification failed" in reason

    expected = scenario.current_scenario_shape("Verify Box")
    data = yaml.safe_load(pools_file.read_text(encoding="utf-8"))
    data["templates"] = {"4242": _attestation_for(expected)}
    pools_file.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert pools.start_template_blocker(store, comp) is None


def test_boxbuilder_attestation_is_written_with_pools_update(tmp_path):
    from boxbuilder import proxmox_build
    manifest = {
        "scenario_name": "Verify Box", "scenario_version": 1,
        "mode": "ranked", "engine_url": "http://10.67.2.2:8080",
        "checks": [{"id": "chk-001", "type": "command_json",
                    "category": "vuln"}],
        "_signature": "ignored",
    }
    manifest_path = tmp_path / "manifest.signed.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    attestation = proxmox_build.template_attestation(
        {"manifest": str(manifest_path), "manifest_sha256": "c" * 64})
    assert attestation["scenario_name"] == "Verify Box"
    assert attestation["check_count"] == 1
    assert attestation["check_ids_sha256"] == tv.checks_digest(manifest["checks"])
    pools = tmp_path / "pools.yaml"
    proxmox_build.update_pools_file(
        str(pools), "Verify Box", 301,
        access_method="ssh", username="u", password="p",
        attestation=attestation,
    )
    saved = yaml.safe_load(pools.read_text(encoding="utf-8"))
    assert saved["scenarios"]["Verify Box"]["template_vm_id"] == 301
    assert saved["templates"]["301"]["check_ids_sha256"] == \
        tv.checks_digest(manifest["checks"])
