"""Agent and scoring CLI entry point."""
import os
import sys

import agent.cli
import agent.config
import agent.platform.detect
from agent.manifest import load_manifest
from agent.runtime import _run_honor, prepare_forensics, run_ranked
from common.schema import Mode

_DEFAULT_CONFIG_PATH = "agent_config.json"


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
