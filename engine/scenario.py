"""Engine-side scenario record parsing, validation, and lookup: the check-in
path loads a rubric only after the box signature is verified, and the admin
and bootstrap paths share exactly one validator."""
import json
import os
import threading
from typing import Optional

import yaml

from common.adversary import validate_adversary_pool
from common.scenario_record import (
    ScenarioModeError,
    build_scenario_parts,
    validate_pool_spec,
    validate_service_record,
)
from common.schema import Rubric, validate_rubric
from engine import pool_config
from engine.store import Store


_CACHE = {}
_SERVICES_CACHE = {}
_CACHE_MAX = 128
_CACHE_LOCK = threading.Lock()


class ScenarioError(Exception):
    """A stored scenario record is missing or malformed."""


def rubric_from_dict(d: dict) -> Rubric:
    return Rubric.from_dict(d)


def _validate_services(services) -> list:
    errors = []
    if services is None:
        return errors
    if not isinstance(services, list):
        return ["services must be a list"]
    seen = set()
    for idx, svc in enumerate(services):
        ref = f"services[{idx}]"
        if not isinstance(svc, dict):
            errors.append(f"{ref} must be an object")
            continue
        for key in ("id", "check_id", "display", "type", "interval_s",
                    "points_per_interval"):
            if key not in svc:
                errors.append(f"{ref} missing required key '{key}'")
        sid = svc.get("id")
        if isinstance(sid, str) and sid:
            if sid in seen:
                errors.append(f"{ref} duplicate service id {sid!r}")
            else:
                seen.add(sid)
        errors.extend(validate_service_record(svc, ref=ref))
    return errors


def _validate_pool_spec(pool) -> list:
    """Validate an engine record's optional ``pool`` block."""
    return validate_pool_spec(pool, allow_env_placeholders=False)


def validate_scenario_record(rubric: dict, adversary: dict,
                             services=None, pool=None) -> list:
    errors = list(validate_rubric(rubric))
    if services is not None:
        errors.extend(_validate_services(services))
    errors.extend(_validate_pool_spec(pool))
    if isinstance(rubric, dict):
        version = rubric.get("scenario_version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 0:
            errors.append("rubric.scenario_version must be a non-negative integer")
        sla_ids = {
            e.get("check_id") for e in (rubric.get("entries") or [])
            if isinstance(e, dict) and isinstance(e.get("sla"), dict)
        }
    else:
        sla_ids = set()
    errors.extend(validate_adversary_pool(adversary))
    if isinstance(adversary, dict) and isinstance(adversary.get("events"), list):
        for idx, event in enumerate(adversary["events"]):
            if not isinstance(event, dict):
                continue
            affects = event.get("affects_check")
            if affects is None:
                continue
            if not isinstance(affects, str) or affects not in sla_ids:
                errors.append(
                    f"adversary.events[{idx}].affects_check must name an SLA "
                    f"check in this rubric, got {affects!r}"
                )
    return errors


def parse_stored_record(record: dict) -> tuple:
    try:
        rubric_dict = json.loads(record["rubric_json"])
        adversary = json.loads(record["adversary_json"])
        errors = validate_scenario_record(rubric_dict, adversary)
        if errors:
            raise ScenarioError("; ".join(errors[:8]))
        return rubric_from_dict(rubric_dict), tuple(adversary.get("events", []))
    except ScenarioError:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        raise ScenarioError(str(exc)) from exc


def load_services(store: Store, scenario_name: str,
                  scenario_version: int) -> list:
    record = store.get_scenario(scenario_name, scenario_version)
    if record is None:
        return []
    key = (id(store), scenario_name, scenario_version, record.get("uploaded_at"))
    with _CACHE_LOCK:
        cached = _SERVICES_CACHE.get(key)
        if cached is not None:
            return cached
    try:
        data = json.loads(record.get("services_json") or "[]")
    except (ValueError, TypeError):
        return []
    result = data if isinstance(data, list) else []
    # Older scenarios can define SLA checks inline without public display names.
    known = {svc.get("check_id") for svc in result if isinstance(svc, dict)}
    try:
        entries = json.loads(record["rubric_json"]).get("entries") or []
    except (AttributeError, ValueError, TypeError):
        entries = []
    result.extend(
        {"check_id": entry["check_id"], "id": entry["check_id"]}
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("sla"), dict)
        and entry.get("check_id") and entry["check_id"] not in known
    )
    with _CACHE_LOCK:
        if len(_SERVICES_CACHE) >= _CACHE_MAX:
            _SERVICES_CACHE.pop(next(iter(_SERVICES_CACHE)))
        _SERVICES_CACHE[key] = result
    return result


class ScenarioNotFound(ScenarioError):
    """No stored record for the requested (name, version)."""


def load_scenario(store: Store, scenario_name: str,
                  scenario_version: int) -> tuple:
    """Load the exact enrolled version; parsed records are cached by upload
    timestamp so a check-in does not re-parse the rubric every cycle."""
    record = store.get_scenario(scenario_name, scenario_version)
    if record is None:
        current = current_box_scenario(scenario_name)
        if current is not None and current[0] != scenario_version:
            raise ScenarioNotFound(
                f"scenario {scenario_name!r} version {scenario_version} is not "
                f"current (engine has v{current[0]}); the competition must be "
                f"discarded and recreated from the current scenario"
            )
        raise ScenarioNotFound(
            f"no engine record for {scenario_name!r} version {scenario_version}"
        )
    key = (id(store), scenario_name, scenario_version)
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached is not None and cached[0] == record["uploaded_at"]:
            return cached[1]
    parsed = parse_stored_record(record)
    with _CACHE_LOCK:
        if len(_CACHE) >= _CACHE_MAX:
            _CACHE.pop(next(iter(_CACHE)))
        _CACHE[key] = (record["uploaded_at"], parsed)
    return parsed


def save_scenario_record(store: Store, rubric: dict, adversary: dict,
                         services: Optional[list] = None,
                         pool: Optional[dict] = None) -> None:
    errors = validate_scenario_record(rubric, adversary, services, pool)
    if errors:
        raise ScenarioError("; ".join(errors))
    store.save_scenario(
        rubric["scenario_name"], rubric["scenario_version"],
        json.dumps(rubric), json.dumps(adversary),
        json.dumps(services or []),
        json.dumps(pool) if pool else None,
    )


def load_pool_spec(store: Store, scenario_name: str,
                   scenario_version: int) -> Optional[dict]:
    record = store.get_scenario(scenario_name, scenario_version)
    if record is None or not record.get("pool_json"):
        return None
    try:
        data = json.loads(record["pool_json"])
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) and data else None


# The engine parses boxes/<box>/scenario.yaml directly with the same
# shared pipeline `boxbuilder compile` uses: the box folder is the
# source of truth, the DB only a serving cache, and no engine_record.json
# is required. Only scenarios with a `ranked:` block are listed;
# competitions migrate forward, never back.


def boxes_dir() -> str:
    """Configured box folder, or ./boxes when it exists."""
    override = os.environ.get("HUITZILOPOCHTLI_BOXES_DIR", "")
    if override:
        return override
    local = os.path.join(os.getcwd(), "boxes")
    return local if os.path.isdir(local) else ""


_SCAN_LOCK = threading.Lock()
_SCAN_CACHE = {"key": None, "result": (None, ())}

#: scenario name -> why its ranked.pool block could not be expanded;
#: replaced whole with every full scan. The box is listed anyway.
_SCAN_POOL_PROBLEMS: dict = {}

#: scenario name -> the current ranked compile's check shape (id/type/category),
#: used by the template-verification gate.
_SCAN_SHAPES: dict = {}


def _pool_expansion_error(message: str) -> bool:
    """True when a build failure is exactly "a pool placeholder stayed ${}".
    Match both halves anyway: an unrelated error must never be repaired by
    dropping the pool."""
    return "unset environment variable" in message and "pool" in message


def _pool_stripped(parsed: dict):
    """The document with the ranked pool block removed; None when there is none."""
    block = parsed.get("ranked")
    if isinstance(block, dict) and block.get("pool"):
        out = dict(parsed)
        out_ranked = dict(block)
        out_ranked.pop("pool", None)
        out["ranked"] = out_ranked
        return out
    if parsed.get("pool"):
        out = dict(parsed)
        out.pop("pool", None)
        return out
    return None


def _scan_box_folder() -> tuple:
    """(scenarios, errors) from one boxes/ pass, cached on file mtimes. A broken
    box never shadows a working one; a missing folder yields (None, ()). A box
    whose pool placeholders cannot expand is kept without the pool."""
    root = boxes_dir()
    if not root:
        return None, ()
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return None, ()
    stamps = []
    sources = []
    for box in entries:
        box_path = os.path.join(root, box)
        if not os.path.isdir(box_path):
            continue
        source = os.path.join(box_path, "scenario.yaml")
        try:
            stamps.append((box, os.stat(source).st_mtime_ns))
        except OSError:
            continue
        sources.append((box_path, source))
    key = (root, tuple(stamps), pool_config.source_stamp())
    with _SCAN_LOCK:
        if _SCAN_CACHE["key"] == key:
            return _SCAN_CACHE["result"]

    try:
        pool_overrides = pool_config.load_overrides()
    except pool_config.PoolConfigError as exc:
        return None, (str(exc),)

    scenarios = {}
    declared = set()
    errors = []
    pool_problems = {}
    shapes = {}
    for box_path, source in sources:
        try:
            with open(source, "r", encoding="utf-8") as f:
                parsed = yaml.safe_load(f.read())
        except (OSError, yaml.YAMLError) as exc:
            errors.append(f"{source}: {exc}")
            continue
        if not isinstance(parsed, dict):
            continue
        scenario = parsed.get("scenario") or {}
        if not isinstance(scenario, dict):
            errors.append(f"{source}: 'scenario' must be a mapping")
            continue
        if not parsed.get("ranked") and scenario.get("mode") != "ranked":
            continue
        parsed = pool_config.apply_overrides(parsed, pool_overrides)
        name = scenario.get("name")
        if isinstance(name, str) and name:
            declared.add(name)
        pool_problem = None
        try:
            parts = build_scenario_parts(parsed, "ranked", source=source)
        except (ScenarioModeError, ValueError, KeyError, TypeError) as exc:
            message = str(exc)
            parts = None
            if _pool_expansion_error(message):
                stripped = _pool_stripped(parsed)
                if stripped is not None:
                    try:
                        parts = build_scenario_parts(stripped, "ranked",
                                                     source=source)
                    except (ScenarioModeError, ValueError, KeyError, TypeError):
                        parts = None
            if parts is None:
                errors.append(f"{source}: {exc}")
                continue
            pool_problem = message
        record = parts["engine_record"]
        rubric = record["rubric"]
        problems = validate_scenario_record(
            rubric, record["adversary"], record["services"], record.get("pool"))
        if problems:
            errors.append(f"{source}: {'; '.join(problems[:4])}")
            continue
        name, version = rubric["scenario_name"], rubric["scenario_version"]
        entry = (version, box_path,
                 (rubric, record["adversary"], record["services"],
                  record.get("pool")))
        previous = scenarios.get(name)
        if previous is None or version > previous[0]:
            if previous is not None:
                errors.append(
                    f"{source}: scenario {name!r} v{version} shadows v"
                    f"{previous[0]} from {previous[1]} (older fork)")
            scenarios[name] = entry
            shapes[name] = [
                {"id": c.id, "type": c.type,
                 "category": getattr(c.category, "value", c.category)}
                for c in parts["check_specs"]
            ]
            if pool_problem:
                pool_problems[name] = pool_problem
            else:
                pool_problems.pop(name, None)
        elif version == previous[0]:
            errors.append(
                f"{source}: scenario {name!r} v{version} is also declared by "
                f"{previous[1]}; rename one of them")
        else:
            errors.append(
                f"{source}: scenario {name!r} v{version} is shadowed by v"
                f"{previous[0]} from {previous[1]} (older fork is ignored)")
    result = (scenarios, tuple(errors))
    with _SCAN_LOCK:
        _SCAN_CACHE["key"] = key
        _SCAN_CACHE["result"] = result
        _SCAN_POOL_PROBLEMS.clear()
        _SCAN_POOL_PROBLEMS.update(pool_problems)
        _SCAN_SHAPES.clear()
        _SCAN_SHAPES.update(shapes)
    return result


def list_box_scenarios() -> list:
    scenarios, _errors = _scan_box_folder()
    if not scenarios:
        return []
    return sorted((name, version, path)
                  for name, (version, path, _record) in scenarios.items())


def box_folder_errors() -> list:
    return list(_scan_box_folder()[1])


def current_box_scenario(scenario_name: str) -> Optional[tuple]:
    scenarios, _errors = _scan_box_folder()
    found = (scenarios or {}).get(scenario_name)
    return None if found is None else (found[0], found[2])


def current_scenario_shape(scenario_name: str) -> Optional[dict]:
    """Current ranked scenario's version and compiled check shape, or None."""
    _scan_box_folder()
    with _SCAN_LOCK:
        checks = _SCAN_SHAPES.get(scenario_name)
        found = (_SCAN_CACHE["result"][0] or {}).get(scenario_name)
        if checks is None or found is None:
            return None
        return {"scenario_name": scenario_name,
                "scenario_version": found[0],
                "checks": [dict(c) for c in checks]}


def load_box_scenario(name: str, version: int) -> Optional[tuple]:
    """(rubric, adversary, services, pool) for the box folder's current version;
    None for any other version (no backlog is served)."""
    current = current_box_scenario(name)
    if current is None or current[0] != version:
        return None
    return current[1]


def list_admin_scenarios() -> list:
    """(name, version, source) for the admin picker: the box folder only; DB
    rows never add entries."""
    return list_box_scenarios()


def pool_problem(scenario_name: str) -> Optional[str]:
    """Why this scenario's ``ranked.pool`` block is unusable, or None (only ever
    from the current scan pass)."""
    scenarios, _errors = _scan_box_folder()
    if not scenarios or scenario_name not in scenarios:
        # Nothing is known about this scenario right now (failed or empty
        # scan): never refuse on a problem recorded against a stale pass.
        return None
    with _SCAN_LOCK:
        return _SCAN_POOL_PROBLEMS.get(scenario_name)


def admin_picker_rows() -> list:
    return [(name, version, path, pool_problem(name))
            for name, version, path in list_admin_scenarios()]


def sync_box_scenarios(store: Store) -> list:
    """Mirror the box folder into the store and purge other stored versions
    except those a live competition still serves; names the folder no longer
    declares are purged only on a clean scan. Returns error strings."""
    scenarios, errors = _scan_box_folder()
    if scenarios is None:
        return list(errors)
    in_use = store.versions_in_use()
    for name, (version, _path, record) in sorted(scenarios.items()):
        rubric, adversary, services, pool = record
        existing = store.get_scenario(name, version)
        unchanged = (
            existing is not None
            and existing.get("rubric_json") == json.dumps(rubric)
            and existing.get("adversary_json") == json.dumps(adversary)
            and existing.get("services_json") == json.dumps(services or [])
            and existing.get("pool_json") == (json.dumps(pool) if pool else None)
        )
        if not unchanged:
            try:
                save_scenario_record(store, rubric, adversary, services, pool)
            except ScenarioError as exc:
                errors.append(f"{name} v{version}: {exc}")
                continue
        retained = {v for (n, v) in in_use if n == name and v != version}
        store.delete_scenario_versions(name, keep_version=version,
                                       keep_versions=retained)
        if retained:
            print(f"scenario {name!r}: keeping v{sorted(retained)} on the "
                  f"engine while live competition(s) still serve it; the "
                  f"folder's current version is v{version}", flush=True)
    if not errors:
        held = {name for (name, _v) in in_use}
        for stored_name, _version, _ts in store.list_scenarios():
            if stored_name not in scenarios and stored_name not in held:
                store.delete_scenario(stored_name)
    return list(errors)
