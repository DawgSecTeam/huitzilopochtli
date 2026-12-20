"""Local on-box config loader. See architecture.md §9.7."""
import json
import sys
from dataclasses import dataclass
from typing import Optional

from common.schema import Mode


@dataclass
class AgentConfig:
    mode: Mode
    manifest_path: str
    rubric_path: Optional[str]
    identity_path: Optional[str]
    report_path: str
    checkin_interval_s: Optional[int]
    authoring_public_key_path: Optional[str] = None
    enrollment_token: Optional[str] = None  # consumed once on first boot
    allow_unsigned_manifest: bool = False  # dev escape hatch; fails closed when unset
    notifications: bool = True
    ca_cert_path: Optional[str] = None  # optional PEM CA bundle for engine TLS
    config_path: Optional[str] = None  # source file, scrubbed after enrollment


def load_config(config_path: str) -> AgentConfig:
    """Read and validate the on-box JSON config, returning an AgentConfig.
    No verification key + no allow_unsigned_manifest => refuses to run."""
    with open(config_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    for key in ("allow_unsigned_manifest", "notifications"):
        if key in data and not isinstance(data[key], bool):
            raise ValueError(
                f"config {config_path!r}: '{key}' must be a JSON boolean "
                f"(got {type(data[key]).__name__}); refusing to guess"
            )

    # Unknown keys are a silent trap: the SIGNED manifest's engine_url is
    # authoritative, never this config. ``engine_url`` is the one deliberate
    # exception -- boxbuilder writes it into every ranked config so the
    # joiner and the pre-bind path have an address before the manifest is
    # read (boxbuilder/artifacts.py:agent_config_dict). It stays ignored, but
    # warning about it on every single run only taught operators to skip the
    # line that does matter.
    known = {"mode", "manifest_path", "rubric_path", "identity_path",
             "report_path", "checkin_interval_s", "authoring_public_key_path",
             "enrollment_token", "allow_unsigned_manifest", "notifications",
             "engine_url", "ca_cert_path"}
    ignored = sorted(set(data) - known)
    if ignored:
        print(f"WARNING: config {config_path!r} carries keys the agent "
              f"ignores: {', '.join(ignored)}"
              + (" (the signed manifest's engine_url is authoritative)"
                 if "engine_url" in ignored else ""),
              file=sys.stderr)

    ca_cert_path = data.get("ca_cert_path")
    if ca_cert_path is not None:
        if not isinstance(ca_cert_path, str) or not ca_cert_path.strip():
            raise ValueError(
                f"config {config_path!r}: 'ca_cert_path' must be a non-empty string"
            )
        ca_cert_path = ca_cert_path.strip()

    config = AgentConfig(
        mode=Mode(data["mode"]),
        manifest_path=data["manifest_path"],
        rubric_path=data.get("rubric_path"),
        identity_path=data.get("identity_path"),
        report_path=data["report_path"],
        checkin_interval_s=data.get("checkin_interval_s"),
        authoring_public_key_path=data.get("authoring_public_key_path"),
        enrollment_token=data.get("enrollment_token"),
        allow_unsigned_manifest=bool(data.get("allow_unsigned_manifest", False)),
        notifications=bool(data.get("notifications", True)),
        ca_cert_path=ca_cert_path,
        config_path=config_path,
    )

    if config.mode == Mode.HONOR:
        if not config.rubric_path:
            raise ValueError(
                f"config {config_path!r}: honor mode requires a non-empty "
                "'rubric_path'"
            )

    if config.mode == Mode.RANKED:
        if not config.identity_path:
            raise ValueError(
                f"config {config_path!r}: ranked mode requires a non-empty "
                "'identity_path'"
            )
        interval = config.checkin_interval_s
        if isinstance(interval, bool) or not isinstance(interval, int) or interval <= 0:
            raise ValueError(
                f"config {config_path!r}: ranked mode requires "
                "'checkin_interval_s' to be a positive integer"
            )

    return config
