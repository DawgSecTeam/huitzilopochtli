"""Per-box deployment values for the engine's box-folder source: a local
gitignored map (mode 0600, never in the repository) keyed by scenario name,
falling back to the committed ``${VAR}`` placeholders."""
import os

import yaml

DEFAULT_PATH = "/etc/huitzilopochtli/pools.yaml"


class PoolConfigError(ValueError):
    """The local pool map is unreadable or malformed."""


def pools_path() -> str:
    return os.environ.get("HUITZILOPOCHTLI_POOLS_FILE", DEFAULT_PATH)


def source_stamp() -> tuple:
    """(path, mtime_ns, size, mode, uid) for the scan cache. Mode and owner ride
    the key because chown/chmod move neither mtime nor size -- a pools file that
    becomes unreadable mid-run must still invalidate the cached scan."""
    path = pools_path()
    try:
        st = os.stat(path)
    except OSError:
        return (path, 0, 0, 0, 0)
    return (path, st.st_mtime_ns, st.st_size, st.st_mode, st.st_uid)


def _load_document(path: str = None) -> dict:
    path = path or pools_path()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f.read())
    except FileNotFoundError:
        return {}
    except OSError as exc:
        hint = ""
        if isinstance(exc, PermissionError):
            hint = (f" (the engine runs as {os.environ.get('USER', '?')}; "
                    f"make the file readable by that user)")
        raise PoolConfigError(f"{path}: {exc}{hint}") from exc
    except yaml.YAMLError as exc:
        raise PoolConfigError(f"{path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise PoolConfigError(f"{path}: expected a mapping with 'scenarios'")
    return data


def load_overrides(path: str = None) -> dict:
    """Scenario name -> pool mapping. A missing file means no overrides."""
    data = _load_document(path)
    scenarios = data.get("scenarios") or {}
    if not isinstance(scenarios, dict):
        raise PoolConfigError(f"{path or pools_path()}: 'scenarios' must be a mapping")
    out = {}
    for name, pool in scenarios.items():
        if not isinstance(name, str) or not name.strip():
            raise PoolConfigError(
                f"{path or pools_path()}: scenario names must be non-empty strings")
        if not isinstance(pool, dict) or not pool:
            raise PoolConfigError(
                f"{path or pools_path()}: scenario {name!r} must map to a pool object")
        out[name] = dict(pool)
    return out


def load_templates(path: str = None) -> dict:
    """Template VMID (as string key) -> verification attestation mapping.

    Missing registry/missing file means an empty mapping; the engine's gate
    decides whether that blocks (enforce mode) or only warns.
    """
    data = _load_document(path)
    templates = data.get("templates") or {}
    if not isinstance(templates, dict):
        raise PoolConfigError(
            f"{path or pools_path()}: 'templates' must be a mapping")
    out = {}
    for vmid, attestation in templates.items():
        if not isinstance(attestation, dict) or not attestation:
            raise PoolConfigError(
                f"{path or pools_path()}: template {vmid!r} must map to a verification object")
        out[str(vmid)] = dict(attestation)
    return out


def apply_overrides(parsed: dict, overrides: dict) -> dict:
    """Replace ``ranked.pool`` for the scenario named in the box file."""
    if not isinstance(parsed, dict) or not overrides:
        return parsed
    scenario = parsed.get("scenario") or {}
    name = scenario.get("name") if isinstance(scenario, dict) else None
    pool = overrides.get(name) if isinstance(name, str) else None
    if not pool:
        return parsed
    ranked = parsed.get("ranked")
    if not isinstance(ranked, dict):
        return parsed
    out = dict(parsed)
    out_ranked = dict(ranked)
    out_ranked["pool"] = dict(pool)
    out["ranked"] = out_ranked
    return out
