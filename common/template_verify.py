"""Shared digests for verifying a ranked template's signed manifest.

The engine cannot read a Proxmox template's guest filesystem. A deploy-side
verifier records what it found in the local pools registry, and the engine
compares that attestation against its own current scenario compile. These
helpers make the comparison a canonical, stdlib-only digest both sides agree
on.
"""
import hashlib
import json
from typing import Mapping


def _category_value(value):
    return getattr(value, "value", value)


def check_shape(checks) -> list:
    """Ordered (id, type, category) tuples from either manifest dicts or
    CheckSpec objects. Order matters: the ranked transform assigns chk-NNN by
    ordinal, so a reordered set is a different manifest."""
    out = []
    for check in checks or []:
        if isinstance(check, Mapping):
            check_id = check.get("id")
            check_type = check.get("type")
            category = check.get("category")
        else:
            check_id = getattr(check, "id", None)
            check_type = getattr(check, "type", None)
            category = getattr(check, "category", None)
        out.append([str(check_id), str(check_type), str(_category_value(category))])
    return out


def checks_digest(checks) -> str:
    payload = json.dumps(check_shape(checks), separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def manifest_payload(manifest: Mapping) -> dict:
    """The signed manifest body without its signature field."""
    return {k: v for k, v in dict(manifest).items()
            if k not in ("_signature", "signature")}


def manifest_content_digest(manifest: Mapping) -> str:
    raw = json.dumps(manifest_payload(manifest), sort_keys=True,
                     separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def attestation_from_manifest(manifest: Mapping, *, manifest_sha256: str,
                              verified_by: str) -> dict:
    """The registry entry recorded after a sealed template was inspected."""
    return {
        "scenario_name": manifest.get("scenario_name"),
        "scenario_version": manifest.get("scenario_version"),
        "mode": manifest.get("mode"),
        "engine_url": manifest.get("engine_url"),
        "manifest_sha256": manifest_sha256,
        "manifest_content_sha256": manifest_content_digest(manifest),
        "check_ids_sha256": checks_digest(manifest.get("checks") or []),
        "check_count": len(manifest.get("checks") or []),
        "verified_by": verified_by,
    }


def verify_attestation(attestation: Mapping, *, scenario_name: str,
                       scenario_version: int, checks,
                       expected_engine_url: str = None) -> str:
    """Return the first disagreement as a human-readable reason, or ''."""
    if not isinstance(attestation, Mapping) or not attestation:
        return "the template has no verification record"
    if attestation.get("scenario_name") != scenario_name:
        return (f"template manifest is for scenario "
                f"{attestation.get('scenario_name')!r}, expected {scenario_name!r}")
    try:
        version = int(attestation.get("scenario_version"))
    except (TypeError, ValueError):
        version = None
    if version != int(scenario_version):
        return (f"template manifest is scenario v{attestation.get('scenario_version')!r}, "
                f"expected v{scenario_version}")
    if attestation.get("mode") not in (None, "ranked"):
        return f"template manifest is mode {attestation.get('mode')!r}, expected 'ranked'"
    if attestation.get("check_ids_sha256") != checks_digest(checks):
        return ("template manifest check ids/types do not match the current "
                "scenario compile (stale template or authored check ids)")
    if not attestation.get("manifest_sha256") or not attestation.get(
            "manifest_content_sha256"):
        return "the template verification record is incomplete"
    if not attestation.get("engine_url"):
        return "the template verification record has no engine_url"
    if expected_engine_url and str(attestation.get("engine_url")).rstrip("/") != \
            str(expected_engine_url).rstrip("/"):
        return (f"template manifest engine_url {attestation.get('engine_url')!r}, "
                f"expected {expected_engine_url!r}")
    return ""
