"""Scenario source -> compiled engine record: the one shared implementation.

authoring/compile.py and engine/scenario.py must produce the *same* record, so
the pure dict pipeline lives here. Stdlib-only: this ships inside the agent
zipapp and must never import PyYAML."""
import copy
import dataclasses
import os
import re
from typing import Optional

from common.matchers import _resolve_tag
from common.schema import (
    Category,
    CheckSpec,
    ForensicsQuestion,
    Rubric,
    RubricEntry,
    SCHEMA_VERSION,
    ServiceSpec,
    SlaParams,
    is_valid_requires_entry,
)

MODES = ("honor", "ranked")

LOOPBACK_ENGINE_URL = "http://127.0.0.1:8080"

RANKED_KEYS = frozenset({"engine_url", "checks", "services", "adversary", "pool"})
_RANKED_KEYS = RANKED_KEYS

POOL_KEYS = frozenset({
    "template_vm_id", "template_vm_access_method", "template_vm_username",
    "template_vm_password", "vm_count", "guac_link_ttl_seconds",
    "dispenser", "private", "group",
})
POOL_ACCESS_METHODS = ("ssh", "vnc", "rdp")
POOL_GROUPS = ("Workshop", "Challenge", "Generic")

_POOL_INT_KEYS = ("template_vm_id", "vm_count", "guac_link_ttl_seconds")
_ENV_PLACEHOLDER_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")


def _is_env_placeholder(value) -> bool:
    return isinstance(value, str) and bool(_ENV_PLACEHOLDER_RE.match(value))


def validate_pool_spec(
    pool,
    *,
    allow_env_placeholders: bool = False,
    prefix: str = "",
) -> list:
    """Validate a ranked scenario's ``pool`` block (stdlib-only)."""
    p = f"{prefix}: " if prefix else ""
    errors = []
    if pool is None:
        return errors
    if not isinstance(pool, dict) or not pool:
        return [f"{p}pool must be a non-empty mapping when present"]
    unknown = sorted(set(pool) - POOL_KEYS)
    if unknown:
        errors.append(f"{p}pool has unknown key(s): {', '.join(unknown)}")
    for key in ("template_vm_id", "template_vm_access_method",
                "template_vm_username", "template_vm_password"):
        if key not in pool:
            errors.append(f"{p}pool missing required key '{key}'")
    vm_id = pool.get("template_vm_id")
    if allow_env_placeholders and _is_env_placeholder(vm_id):
        pass
    elif vm_id is not None and (isinstance(vm_id, bool) or not isinstance(vm_id, int)
                                or vm_id < 1):
        errors.append(f"{p}pool.template_vm_id must be a positive integer")
    access = pool.get("template_vm_access_method")
    if access is not None and access not in POOL_ACCESS_METHODS:
        errors.append(
            f"{p}pool.template_vm_access_method must be one of "
            f"{POOL_ACCESS_METHODS!r}, got {access!r}"
        )
    for key in ("template_vm_username", "template_vm_password"):
        value = pool.get(key)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            errors.append(f"{p}pool.{key} must be a non-empty string")
    for key, minimum in (("vm_count", 0), ("guac_link_ttl_seconds", 60)):
        value = pool.get(key)
        if allow_env_placeholders and _is_env_placeholder(value):
            continue
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)
                                  or value < minimum):
            errors.append(f"{p}pool.{key} must be an integer >= {minimum}")
    for key in ("dispenser", "private"):
        value = pool.get(key)
        if value is not None and not isinstance(value, bool):
            errors.append(f"{p}pool.{key} must be a boolean")
    group = pool.get("group")
    if group is not None and group not in POOL_GROUPS:
        errors.append(
            f"{p}pool.group must be one of {POOL_GROUPS!r}, got {group!r}"
        )
    return errors


def validate_service_record(svc, ref: str = "service") -> list:
    """Validate one compiled/stored service record (stdlib-only)."""
    errors = []
    if not isinstance(svc, dict):
        return [f"{ref} must be a mapping"]
    if not isinstance(svc.get("id"), str) or not svc.get("id"):
        errors.append(f"{ref}.id must be a non-empty string")
    if not isinstance(svc.get("check_id"), str) or not svc.get("check_id"):
        errors.append(f"{ref}.check_id must be a non-empty string")
    if not isinstance(svc.get("display"), str) or not svc.get("display").strip():
        errors.append(f"{ref}.display must be a non-empty string")
    if not isinstance(svc.get("type"), str) or not svc.get("type"):
        errors.append(f"{ref}.type must be a non-empty string")
    for key in ("interval_s", "points_per_interval"):
        val = svc.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
            errors.append(f"{ref}.{key} must be a positive integer")
    return errors

_DEFAULT_TIMEOUT_S = 5.0
_DEFAULT_HOST_ID = "localhost"
_DEFAULT_FORENSICS_PATH = "Forensics-Questions.txt"


class ScenarioModeError(ValueError):
    """The requested build target does not match what the file authored."""


def expand_env(value: str, where: str) -> str:
    """Expand ``${VAR}`` in an authored string. Unset vars are an error: a
    silently empty template id or password would be a bad deployment."""
    if "${" not in value:
        return value
    out = os.path.expandvars(value)
    if "${" in out:
        raise ScenarioModeError(
            f"{where}: unset environment variable in {value!r}; export it before "
            f"building (the committed scenario names no deployment specifics)"
        )
    return out


def expand_pool(pool: dict) -> dict:
    """Expand ``${VAR}`` in every pool value and coerce integer fields."""
    if not isinstance(pool, dict):
        return pool
    expanded = {}
    for key, value in pool.items():
        if isinstance(value, str):
            value = expand_env(value, f"ranked.pool.{key}")
            if key in _POOL_INT_KEYS and value.lstrip("-").isdigit():
                value = int(value)
        expanded[key] = value
    return expanded


def base_mode(parsed: dict) -> str:
    scenario = parsed.get("scenario") or {}
    return scenario.get("mode") or "honor"


def resolve_engine_url(parsed: dict, mode: str, override: str = None,
                       source: str = "<scenario>") -> str:
    """override > $HUITZILOPOCHTLI_ENGINE_URL > ranked.engine_url > scenario.engine_url."""
    if mode != "ranked":
        return None
    block = parsed.get("ranked") or {}
    url = (override
           or os.environ.get("HUITZILOPOCHTLI_ENGINE_URL")
           or block.get("engine_url")
           or (parsed.get("scenario") or {}).get("engine_url"))
    if not url:
        raise ScenarioModeError(
            f"{source}: a ranked build needs an engine_url; name one in the "
            f"ranked block or pass --engine-url / $HUITZILOPOCHTLI_ENGINE_URL")
    return url


def ranked_block(parsed: dict) -> dict:
    block = parsed.get("ranked")
    return block if isinstance(block, dict) else {}


def ranked_only_checks(parsed: dict) -> list:
    checks = ranked_block(parsed).get("checks") or []
    return list(checks)


def merge_effective(parsed: dict, mode: str, engine_url: str = None,
                    source: str = "<scenario>") -> dict:
    """Return the scenario as it should be compiled for ``mode``.

    scenario, checks, theme, forensics; ranked only adds services/adversary/pool."""
    if mode not in MODES:
        raise ScenarioModeError(f"{source}: mode must be one of {MODES!r}, got {mode!r}")

    scenario = dict(parsed.get("scenario") or {})
    declared = scenario.get("mode") or "honor"
    if declared not in MODES:
        raise ScenarioModeError(
            f"{source}: scenario.mode must be one of {MODES!r}, got {declared!r}")

    if mode == "honor" and declared == "ranked":
        raise ScenarioModeError(
            f"{source}: scenario.mode is 'ranked' and no honor variant is authored; "
            f"a ranked scenario cannot be built as an honor box")

    effective = {
        "scenario": scenario,
        "checks": [copy.deepcopy(c) for c in (parsed.get("checks") or [])],
        "theme": copy.deepcopy(parsed.get("theme")),
        "forensics": [copy.deepcopy(f) for f in (parsed.get("forensics") or [])],
        "services": [],
        "adversary": {},
    }

    if mode == "ranked":
        block = ranked_block(parsed)
        if declared == "honor" and not block:
            raise ScenarioModeError(
                f"{source}: no ranked variant is authored (add a top-level "
                f"'ranked:' block to build this scenario as a ranked box)")
        unknown = sorted(set(block) - _RANKED_KEYS)
        if unknown:
            raise ScenarioModeError(
                f"{source}: unknown key(s) in the ranked block: {', '.join(unknown)} "
                f"(allowed: {', '.join(sorted(_RANKED_KEYS))})")

        effective["checks"] = effective["checks"] + [
            copy.deepcopy(c) for c in ranked_only_checks(parsed)
        ]
        effective["scenario"] = dict(scenario)
        effective["scenario"]["mode"] = "ranked"
        effective["scenario"]["engine_url"] = resolve_engine_url(
            parsed, mode, engine_url, source=source)
        effective["services"] = list(block.get("services") or parsed.get("services") or [])
        effective["adversary"] = block.get("adversary") or parsed.get("adversary") or {}
        pool = block.get("pool") if block.get("pool") else parsed.get("pool")
        if pool:
            effective["pool"] = expand_pool(pool)
    else:
        # Honor builds never see ranked content: strip it so a ranked: block
        # cannot leak into an honor manifest.
        effective["scenario"] = dict(scenario)
        effective["scenario"].pop("engine_url", None)

    return effective


def _compile_requires(check: dict) -> list:
    """Validate and normalize one check's optional ``requires`` list.

    Missing entries make the collector refuse the check (unavailable, never
    a pass) — that kills the ``command -v <tool> || echo true`` escape hatch
    on un-provisioned hosts. Absent compiles to []."""
    requires = check.get("requires")
    if requires is None:
        return []
    if not isinstance(requires, list) or not requires:
        raise ValueError(
            f"check {check.get('id')!r}: requires must be a non-empty list "
            f"of binary names or absolute paths, got {requires!r}"
        )
    out = []
    for entry in requires:
        if not is_valid_requires_entry(entry):
            raise ValueError(
                f"check {check.get('id')!r}: requires entry {entry!r} must be "
                f"a non-empty bare command name or an absolute path"
            )
        out.append(entry)
    return out


#: What ranked manifests ship instead of real check titles — see the ranked
#: anti-oracle transform in build_scenario_parts.
_RANKED_GENERIC_TITLES = {
    "vuln": "Hardening finding",
    "penalty": "Protective constraint",
    "prohibited": "Prohibited item",
}


def _build_check_spec(check: dict) -> CheckSpec:
    expect = check.get("expect", {}) or {}
    return CheckSpec(
        id=check["id"],
        type=check["type"],
        category=Category(check["category"]),
        host_id=check.get("host_id", _DEFAULT_HOST_ID),
        collect_params=check.get("collect", {}),
        display_title=check["display"],
        display_max_points=check["max_points"],
        timeout_s=check.get("timeout_s", _DEFAULT_TIMEOUT_S),
        is_sla=bool(check.get("is_sla") or ("sla" in expect)),
        requires=_compile_requires(check),
    )


def _build_rubric_entry(check: dict) -> RubricEntry:
    expect = dict(check.get("expect", {}) or {})
    category = check["category"]

    points = expect.pop("points", 0)
    sla_raw = expect.pop("sla", None)

    if isinstance(points, bool) or not isinstance(points, int):
        raise ValueError(
            f"check {check.get('id')!r}: expect.points must be an integer, "
            f"got {points!r}"
        )

    matcher = dict(expect)
    resolved_tag = _resolve_tag(matcher)
    if resolved_tag and "tag" not in matcher:
        matcher["tag"] = resolved_tag

    if category in ("penalty", "prohibited"):
        points = -abs(points)

    sla = None
    if sla_raw is not None:
        if not isinstance(sla_raw, dict):
            raise ValueError(
                f"check {check.get('id')!r}: expect.sla must be a mapping, "
                f"got {type(sla_raw).__name__}"
            )
        unknown = sorted(set(sla_raw) - set(SlaParams.__dataclass_fields__))
        if unknown:
            raise ValueError(
                f"check {check.get('id')!r}: expect.sla has unknown key(s): "
                f"{', '.join(unknown)}"
            )
        sla = SlaParams(
            interval_s=sla_raw["interval_s"],
            points_per_interval=sla_raw["points_per_interval"],
            hysteresis_fail_n=sla_raw.get("hysteresis_fail_n", 2),
            hysteresis_ok_n=sla_raw.get("hysteresis_ok_n", 2),
            max_intervals_per_checkin=sla_raw.get("max_intervals_per_checkin", 3),
        )

    return RubricEntry(
        check_id=check["id"],
        category=Category(category),
        matcher=matcher,
        points=points,
        sla=sla,
        display_title=str(check.get("_ranked_title") or check.get("display", "")),
    )


def _build_forensics(question: dict, ordinal: int) -> tuple:
    """Compile one forensics question into (CheckSpec, RubricEntry).

    The CheckSpec (public, shipped in the manifest) carries only the question
    text and where to read answers from; the answer key lives solely in the
    RubricEntry matcher (engine-side in ranked, on-box rubric.json in honor).
    """
    fq_id = question["id"]
    path = question.get("path", _DEFAULT_FORENSICS_PATH)
    points = question["points"]

    spec = CheckSpec(
        id=fq_id,
        type="forensics_answer",
        category=Category.VULN,
        host_id=_DEFAULT_HOST_ID,
        collect_params={
            "path": path,
            "question_id": fq_id,
            "ordinal": ordinal,
        },
        display_title=question["question"],
        display_max_points=points,
        timeout_s=_DEFAULT_TIMEOUT_S,
    )

    if "answer" in question and "answers" in question:
        matcher = {
            "tag": "answer_equals",
            "value": question["answer"],
            "accept": list(question["answers"]),
        }
    elif "answers" in question:
        matcher = {"tag": "answer_equals", "accept": list(question["answers"])}
    else:
        matcher = {"tag": "answer_equals", "value": question["answer"]}

    entry = RubricEntry(
        check_id=fq_id,
        category=Category.VULN,
        matcher=matcher,
        points=points,
    )
    return spec, entry


SERVICE_KEYS = frozenset({
    "id", "display", "type", "collect", "expect", "interval_s",
    "points_per_interval", "hysteresis_fail_n", "hysteresis_ok_n",
    "max_intervals_per_checkin", "timeout_s", "solution",
})
_SERVICE_KEYS = SERVICE_KEYS


def _build_service(service: dict) -> tuple:
    """Expand one services[] entry into (CheckSpec, RubricEntry, ServiceSpec).

    The ``svc_`` id prefix keeps services from colliding with author check
    ids; expected values stay in the rubric, display metadata in the manifest."""
    sid = service["id"]
    check_id = f"svc_{sid}"
    display = service["display"]
    collect = dict(service.get("collect") or {})
    expect = dict(service.get("expect") or {})
    expect["points"] = 0
    expect["sla"] = {
        "interval_s": service["interval_s"],
        "points_per_interval": service["points_per_interval"],
        "hysteresis_fail_n": service.get("hysteresis_fail_n", 2),
        "hysteresis_ok_n": service.get("hysteresis_ok_n", 2),
        "max_intervals_per_checkin": service.get("max_intervals_per_checkin", 3),
    }
    check = {
        "id": check_id,
        "type": service["type"],
        "category": "vuln",
        "display": f"SERVICE: {display}",
        "max_points": service["points_per_interval"],
        "collect": collect,
        "expect": expect,
        "is_sla": True,
        "timeout_s": service.get("timeout_s", _DEFAULT_TIMEOUT_S),
    }
    meta = ServiceSpec(
        id=sid,
        check_id=check_id,
        display=display,
        type=service["type"],
        interval_s=service["interval_s"],
        points_per_interval=service["points_per_interval"],
    )
    return check, meta


def build_scenario_parts(parsed: dict, mode: Optional[str] = None,
                         engine_url: Optional[str] = None,
                         source: str = "<scenario>") -> dict:
    """Parsed scenario -> every compiled artefact both consumers need.

    Keys: effective, check_specs, rubric_entries, forensics_questions,
    service_specs, rubric, engine_record. Raises on uncompilable content;
    structural record validation is the caller's job."""
    effective = merge_effective(parsed, mode or base_mode(parsed),
                                engine_url=engine_url, source=source)

    scenario = effective["scenario"]
    # Deep-copy checks before the ranked anti-oracle transform so `effective`
    # keeps original authored IDs and display titles for compile-time linting.
    checks = [copy.deepcopy(c) for c in effective["checks"]]
    forensics = effective["forensics"]

    # Ranked anti-oracle transform: the signed manifest is world-readable on
    # the box and players may have root, so it must not carry the answer key
    ranked = scenario["mode"] == "ranked"
    id_map = {}
    if ranked:
        for ordinal, check in enumerate(checks, start=1):
            old_id = check.get("id")
            if not old_id:
                continue
            new_id = f"chk-{ordinal:03d}"
            id_map[old_id] = new_id
            check["id"] = new_id
            check["_ranked_title"] = str(check.get("display", ""))
            check["display"] = _RANKED_GENERIC_TITLES.get(
                check.get("category"), "Hardening check")

    service_specs = []
    service_check_ids = {}
    for service in effective["services"]:
        check, meta = _build_service(service)
        checks.append(check)
        service_specs.append(meta)
        service_check_ids[service["id"]] = check["id"]

    adversary_raw = effective["adversary"] or {}
    if (service_check_ids or id_map) and isinstance(adversary_raw, dict):
        rewritten = []
        for event in adversary_raw.get("events", []):
            if isinstance(event, dict):
                target = event.get("affects_check")
                if isinstance(target, str):
                    target = id_map.get(target, target)
                    if target in service_check_ids:
                        target = service_check_ids[target]
                    event = dict(event)
                    event["affects_check"] = target
            rewritten.append(event)
        adversary_raw = dict(adversary_raw)
        adversary_raw["events"] = rewritten

    check_specs = [_build_check_spec(c) for c in checks]
    rubric_entries = [_build_rubric_entry(c) for c in checks]

    forensics_questions = []
    for ordinal, fq in enumerate(forensics, start=1):
        spec, entry = _build_forensics(fq, ordinal)
        check_specs.append(spec)
        rubric_entries.append(entry)
        forensics_questions.append(
            ForensicsQuestion(
                id=fq["id"], question=fq["question"], max_points=fq["points"]
            )
        )

    rubric = Rubric(
        schema_version=SCHEMA_VERSION,
        scenario_name=scenario["name"],
        scenario_version=scenario["version"],
        entries=rubric_entries,
    )

    engine_record = {
        "rubric": dataclasses.asdict(rubric),
        "adversary": adversary_raw,
        "services": [dataclasses.asdict(s) for s in service_specs],
        "mode": scenario["mode"],
    }
    # Prerequisites for engine views only; the box learns unavailability
    # from ``unavailable`` evidence, never from this map. Omitted when none.
    requires_map = {spec.id: list(spec.requires)
                    for spec in check_specs if spec.requires}
    if requires_map:
        engine_record["requires"] = requires_map
    if "pool" in effective:
        engine_record["pool"] = effective["pool"]

    return {
        "effective": effective,
        "check_specs": check_specs,
        "rubric_entries": rubric_entries,
        "forensics_questions": forensics_questions,
        "service_specs": service_specs,
        "rubric": rubric,
        "engine_record": engine_record,
    }
