"""Agent entrypoint. See architecture.md §15."""
import os
import subprocess  # noqa: F401 — re-exported for compat with tests
import sys
import time  # noqa: F401 — re-exported for compat with tests

import agent.cli
import agent.config
import agent.platform.detect
from agent.manifest import load_manifest
from agent.runtime import (  # noqa: F401 — re-exported for compat with tests
    _BOOT_ID_PATH,
    _WallClock,
    _cached_ranked_response,
    _enrolled_marker_path,
    _ensure_enrolled,
    _executed_directives_path,
    _grant_windows_write_acl,
    _honor_interval_s,
    _load_executed_directives,
    _load_rubric,
    _mark_enrolled,
    _non_root_dir_owner,
    _primary_desktop_dir,
    _read_boot_id,
    _run_directives,
    _ranked_loop,
    _run_honor,
    _save_executed_directives,
    _sync_desktop_copies,
    _theme_title,
    _warn_if_plain_http,
    _write_forensics_template,
    _write_ranked_placeholder,
    _write_text_atomic,
    honor_grade,
    prepare_forensics,
    run_ranked,
)
from common.schema import (  # noqa: F401 — re-exported for compat with tests
    CheckSpec,
    Manifest,
    Mode,
    Rubric,
    RubricEntry,
    SlaParams,
)

_DEFAULT_CONFIG_PATH = "agent_config.json"

# Compatibility aliases for callers/tests importing legacy private names.
_load_manifest = load_manifest
_prepare_forensics = prepare_forensics
_run_ranked = run_ranked
_check_spec_from_dict = CheckSpec.from_dict
_manifest_from_dict = Manifest.from_dict
_sla_params_from_dict = SlaParams.from_dict
_rubric_entry_from_dict = RubricEntry.from_dict
_rubric_from_dict = Rubric.from_dict


def main() -> None:
    argv = sys.argv[1:]
    invoked_as_huitz = (
        os.path.basename(sys.argv[0] or "").rsplit(".", 1)[0] == "huitz"
    )
    if argv:
        head = argv[0]
        if head in ("-h", "--help") or head in agent.cli.VERBS or (
                "/" not in head and "." not in head and "\\" not in head):
            from agent.cli import main as cli_main
            raise SystemExit(cli_main(argv))
    elif invoked_as_huitz:
        from agent.cli import main as cli_main
        raise SystemExit(cli_main([]))

    config_path = argv[0] if argv else _DEFAULT_CONFIG_PATH
    config = agent.config.load_config(config_path)

    manifest = load_manifest(
        config.manifest_path,
        config.authoring_public_key_path,
        allow_unsigned=config.allow_unsigned_manifest,
    )
    if manifest.mode != config.mode:
        raise ValueError(
            f"config mode {config.mode.value!r} does not match the signed "
            f"manifest mode {manifest.mode.value!r}; refusing to run a mode "
            f"the box was not provisioned for"
        )
    ctx = agent.platform.detect.detect()

    prepare_forensics(
        manifest, os.path.dirname(os.path.abspath(config_path))
    )

    if config.mode == Mode.HONOR:
        _run_honor(config, manifest, ctx)
    elif config.mode == Mode.RANKED:
        run_ranked(config, manifest, ctx)
    else:
        raise ValueError(f"unknown mode: {config.mode!r}")


if __name__ == "__main__":
    main()
