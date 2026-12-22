"""Engine-side template verification gate.

The local pools document may carry a top-level ``templates`` registry written
by the deploy-side verifier after inspecting a sealed template. The engine
compares that attestation with its own current scenario compile; it never reads
a Proxmox template itself.
"""
import os
import sys
import threading

from common import template_verify as _tv
from engine import pool_config
from engine import scenario as scenario_mod

_GATE_MODES = ("off", "warn", "enforce")
_WARNED = set()
_WARN_LOCK = threading.Lock()


def gate_mode() -> str:
    raw = (os.environ.get("HUITZILOPOCHTLI_TEMPLATE_GATE") or "warn").strip().lower()
    return raw if raw in _GATE_MODES else "warn"


def expected_engine_url() -> str:
    value = (os.environ.get("HUITZILOPOCHTLI_EXPECTED_ENGINE_URL") or "").strip()
    return value.rstrip("/")


def verification_problem(template_vm_id, scenario_name: str,
                         scenario_version: int = None) -> str:
    """Why this template cannot be proven to match the current scenario, or ''."""
    if template_vm_id is None:
        return "the pool has no template_vm_id"
    try:
        templates = pool_config.load_templates()
    except pool_config.PoolConfigError as exc:
        return f"cannot read the template verification registry: {exc}"
    attestation = templates.get(str(template_vm_id))
    if not attestation:
        return (f"template {template_vm_id} has no verification record in the "
                "local template registry")
    expected = scenario_mod.current_scenario_shape(scenario_name)
    if expected is None:
        return f"no current box-folder scenario named {scenario_name!r} to verify against"
    if scenario_version is not None and int(scenario_version) != int(
            expected["scenario_version"]):
        return (f"scenario {scenario_name!r} is v{expected['scenario_version']} "
                f"in the box folder, not v{scenario_version}")
    return _tv.verify_attestation(
        attestation,
        scenario_name=scenario_name,
        scenario_version=expected["scenario_version"],
        checks=expected["checks"],
        expected_engine_url=expected_engine_url(),
    )


def _warn_once(subject: str, reason: str) -> None:
    key = (subject, reason)
    with _WARN_LOCK:
        if key in _WARNED:
            return
        _WARNED.add(key)
    print(f"template verification warning for {subject}: {reason}", file=sys.stderr)


def gate_blocker_for_specs(entries, *, subject: str = "") -> str:
    """Apply the configured mode to a list of (tag, spec, scenario_name,
    scenario_version) entries. Returns a blocker only in enforce mode."""
    mode = gate_mode()
    if mode == "off":
        return ""
    problems = []
    for tag, spec, scenario_name, scenario_version in entries:
        if not spec:
            continue
        reason = verification_problem(spec.get("template_vm_id"),
                                      scenario_name, scenario_version)
        if reason:
            problems.append(f"{tag}: {reason}")
    if not problems:
        return ""
    detail = "; ".join(problems)
    if mode == "enforce":
        return f"Template verification failed ({detail}). Verify/rebuild the template and record it before provisioning."
    _warn_once(subject or detail[:120], detail)
    return ""
