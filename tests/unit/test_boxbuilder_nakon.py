"""Unit tests for boxbuilder.nakon (subprocess wrappers + address reconciliation).

The build/deploy wrappers are tested by putting a fake `nakon` on PATH that
emits the documented --json shapes. We never hit a real vulndb or SSH target.
"""
import json
import os
import sys
import textwrap

import pytest

from boxbuilder import nakon


def test_resolve_nakon_dir_explicit(tmp_path):
    fake = tmp_path / "nakon"
    (fake / "nakon").mkdir(parents=True)
    (fake / "nakon" / "cli.py").write_text("# stub\n")
    assert nakon.resolve_nakon_dir(str(fake)) == str(fake)


def test_resolve_nakon_dir_env(tmp_path, monkeypatch):
    fake = tmp_path / "envnakon"
    (fake / "nakon").mkdir(parents=True)
    (fake / "nakon" / "cli.py").write_text("# stub\n")
    monkeypatch.setenv("NAKON_DIR", str(fake))
    assert nakon.resolve_nakon_dir() == str(fake)


def test_resolve_nakon_dir_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("NAKON_DIR", str(tmp_path / "nope"))
    with pytest.raises(nakon.NakonError, match="nakon repo not found"):
        nakon.resolve_nakon_dir()


def _install_fake_nakon(tmp_path, monkeypatch, *, build_json=None, deploy_json=None,
                        exit_code=0):
    """Create a fake `python3 -m nakon` by pointing NAKON_DIR at a dir whose
    `nakon/__main__.py` prints the canned JSON. The wrappers invoke
    `sys.executable -m nakon` with cwd=NAKON_DIR, so this is exactly what they
    run."""
    ndir = tmp_path / "nakon"
    pkg = ndir / "nakon"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text("# marker for resolve_nakon_dir\n")
    main = pkg / "__main__.py"
    build_blob = json.dumps(build_json) if build_json is not None else "null"
    deploy_blob = json.dumps(deploy_json) if deploy_json is not None else "null"
    main.write_text(textwrap.dedent(f"""\
        import sys, json
        cmd = sys.argv[1] if len(sys.argv) > 1 else ""
        # log to stderr, result to stdout (one JSON line), like real nakon
        if cmd == "build":
            sys.stderr.write("[nakon] building...\\n")
            print({build_blob!r})
        elif cmd == "deploy":
            sys.stderr.write("[nakon] deploying...\\n")
            print({deploy_blob!r})
        sys.exit({exit_code})
    """))
    monkeypatch.setenv("NAKON_DIR", str(ndir))
    return str(ndir)


def test_build_bundle_parses_summary(tmp_path, monkeypatch):
    ndir = _install_fake_nakon(
        tmp_path, monkeypatch,
        build_json={"bundle_id": "abc123", "path": "bundles/abc123",
                    "plans": 1, "machines": 1},
    )
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}")
    info = nakon.build_bundle(ndir, str(cfg))
    assert info["bundle_id"] == "abc123"
    assert os.path.isabs(info["path"])
    assert info["path"].endswith("bundles/abc123")


def test_build_bundle_handles_log_lines_before_json(tmp_path, monkeypatch):
    """Real nakon prints log lines on stdout BEFORE the final --json line when
    not perfectly disciplined; we take splitlines()[-1]. Confirm robustness."""
    pkg = tmp_path / "nakon" / "nakon"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text("# marker\n")
    (pkg / "__main__.py").write_text(
        'import sys,json; '
        'print("stray log line"); '
        'print(json.dumps({"bundle_id":"z","path":"b/z","plans":0,"machines":0}))'
    )
    monkeypatch.setenv("NAKON_DIR", str(tmp_path / "nakon"))
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}")
    info = nakon.build_bundle(str(tmp_path / "nakon"), str(cfg))
    assert info["bundle_id"] == "z"


def test_build_bundle_nonzero_exit_raises(tmp_path, monkeypatch):
    ndir = _install_fake_nakon(tmp_path, monkeypatch, build_json={}, exit_code=1)
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}")
    with pytest.raises(nakon.NakonError) as ei:
        nakon.build_bundle(ndir, str(cfg))
    assert ei.value.returncode == 1


def test_deploy_bundle_parses_outcome(tmp_path, monkeypatch):
    ndir = _install_fake_nakon(
        tmp_path, monkeypatch,
        deploy_json={"bundle_id": "b", "machines": [
            {"name": "web01", "ip": "1.2.3.4", "plan_id": "p", "error": None,
             "exit_status": 0, "steps": [], "failures": []}],
            "failures": 0, "ok": True, "log_dir": None},
    )
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}")
    out = nakon.deploy_bundle(ndir, "/bundle", str(cfg))
    assert out["ok"] is True
    assert out["failures"] == 0


def test_deploy_bundle_handles_pretty_multiline_json(tmp_path, monkeypatch):
    deploy_json = {
        "bundle_id": "e3b66c7ba68065e4db456188c108d560eedc0a2e3bac5e5ca939bd5ff6714dfd",
        "failures": 0,
        "log_dir": "/home/hna/dev/dawgsec/nakon/bundles/e3b66c7ba68065e4/runs/20260806-151830",
        "machines": [
            {
                "error": None,
                "exit_status": 0,
                "failures": [],
                "ip": "192.0.2.138",
                "name": "web01",
                "plan_id": "e6fbf0c7dfba3f480f5d11a61f250d483a2f0ca81254219616dea7f38eb9d6fb",
                "steps": [
                    {"index": "000", "kind": "config", "name": "nginx", "rc": 0, "seconds": 2},
                    {"index": "001", "kind": "config", "name": "ssh", "rc": 0, "seconds": 2},
                    {"index": "002", "kind": "config", "name": "ssh-root-login", "rc": 0, "seconds": 0},
                    {"index": "003", "kind": "config", "name": "suid-find", "rc": 0, "seconds": 0},
                ],
            }
        ],
        "ok": True,
    }

    ndir = tmp_path / "nakon"
    pkg = ndir / "nakon"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text("# marker for resolve_nakon_dir\n")
    pretty_blob = json.dumps(deploy_json, indent=2, sort_keys=True)
    (pkg / "__main__.py").write_text(
        "import sys, json\n"
        "sys.stderr.write('[nakon] deploying...\\n')\n"
        f"print({pretty_blob!r})\n"
        "sys.exit(0)\n"
    )
    monkeypatch.setenv("NAKON_DIR", str(ndir))

    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}")
    out = nakon.deploy_bundle(str(ndir), "/bundle", str(cfg))
    assert out["ok"] is True
    assert out["failures"] == 0
    assert out["bundle_id"] == deploy_json["bundle_id"]
    assert out["log_dir"] == deploy_json["log_dir"]
    assert out["machines"][0]["name"] == "web01"
    assert out["machines"][0]["exit_status"] == 0
    assert [s["name"] for s in out["machines"][0]["steps"]] == [
        "nginx", "ssh", "ssh-root-login", "suid-find",
    ]


def test_deploy_bundle_strict_failure_raises(tmp_path, monkeypatch):
    ndir = _install_fake_nakon(
        tmp_path, monkeypatch,
        deploy_json={"ok": False, "failures": 1, "machines": [], "log_dir": None},
        exit_code=1,
    )
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}")
    with pytest.raises(nakon.NakonError):
        nakon.deploy_bundle(ndir, "/bundle", str(cfg), strict=True)


AGENT_CONFIG = {
    "machines": [
        {"id": 1, "name": "web01", "ip": "192.0.2.5", "os": "linux",
         "user": "agentuser", "password": "agentpass",
         "configurations": ["nginx", "ssh-root-login"]},
    ]
}


def test_derive_deploy_config_uses_provider_address(tmp_path):
    derived = nakon.derive_deploy_config(
        AGENT_CONFIG, "web01", host="198.51.100.99",
        user="provideruser", password="providerpass", port=2222,
    )
    m = derived["machines"][0]
    assert m["ip"] == "198.51.100.99"
    assert m["user"] == "provideruser"
    assert m["password"] == "providerpass"
    assert m["port"] == 2222
    assert m["configurations"] == ["nginx", "ssh-root-login"]
    assert m["name"] == "web01"
    assert m["os"] == "linux"


def test_derive_deploy_config_unknown_machine(tmp_path):
    with pytest.raises(KeyError, match="not found"):
        nakon.derive_deploy_config(AGENT_CONFIG, "nope", "h", "u", "p")


def test_first_machine_name():
    assert nakon.first_machine_name(AGENT_CONFIG) == "web01"


def test_first_machine_name_empty():
    with pytest.raises(ValueError, match="no machines"):
        nakon.first_machine_name({"machines": []})


def _install_noisy_nakon(tmp_path, stream="stdout", nbytes=100000, exit_code=0):
    """A fake nakon that emits `nbytes` on one stream (default stdout)."""
    ndir = tmp_path / "nakon"
    pkg = ndir / "nakon"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text("# marker for resolve_nakon_dir\n")
    (pkg / "__main__.py").write_text(
        f"import sys\nsys.{stream}.write('x' * {nbytes})\nsys.exit({exit_code})\n"
    )
    return str(ndir)


def test_run_nakon_rejects_output_over_the_capture_limit(tmp_path, monkeypatch):
    """#137: unbounded capture_output let a runaway child exhaust the
    parent's memory; output over the cap must fail closed."""
    ndir = _install_noisy_nakon(tmp_path, nbytes=100000)
    monkeypatch.setattr(nakon, "_OUTPUT_LIMIT_BYTES", 1024)
    with pytest.raises(nakon.NakonError, match="output capture limit"):
        nakon.catalog_check(ndir, "cfg.json")


def test_run_nakon_rejects_stderr_over_the_capture_limit(tmp_path, monkeypatch):
    ndir = _install_noisy_nakon(tmp_path, stream="stderr", nbytes=100000,
                                exit_code=1)
    monkeypatch.setattr(nakon, "_OUTPUT_LIMIT_BYTES", 1024)
    with pytest.raises(nakon.NakonError, match="output capture limit"):
        nakon.catalog_check(ndir, "cfg.json")


def test_run_nakon_output_under_the_limit_still_parses(tmp_path, monkeypatch):
    """The bound must not break legitimate output (existing fake-nakon
    tests exercise the default 16 MiB limit; here a tiny limit still
    passes a small result through)."""
    ndir = _install_fake_nakon(
        tmp_path, monkeypatch,
        build_json={"bundle_id": "abc123", "path": "bundles/abc123",
                    "plans": 1, "machines": 1},
    )
    monkeypatch.setattr(nakon, "_OUTPUT_LIMIT_BYTES", 65536)
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}")
    info = nakon.build_bundle(ndir, str(cfg))
    assert info["bundle_id"] == "abc123"
