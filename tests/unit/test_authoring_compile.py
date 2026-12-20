"""Unit tests for authoring/compile.py theme asset handling.

Regression coverage for #166/#122: theme.readme / theme.logo contents are
embedded into the signed manifest, which is distributed to participants, so
the referenced files must be confined to the scenario directory.
"""
import base64
import json
import os

import pytest
import yaml

from authoring.compile import compile_scenario
from common.crypto.signing import keypair


def _write_scenario(dirpath, theme, name="scenario.yaml"):
    scenario = {
        "scenario": {"name": "t", "version": 1, "mode": "honor",
                     "hosts": ["localhost"]},
        "theme": theme,
        "checks": [{
            "id": "c1", "type": "file_regex", "category": "vuln",
            "display": "D", "max_points": 5,
            "collect": {"path": "/etc/x", "extract": "x=(\\w+)"},
            "expect": {"equals": "y", "points": 5},
        }],
    }
    yaml_path = os.path.join(dirpath, name)
    with open(yaml_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(scenario, f)
    return yaml_path


def _compile(yaml_path, out_dir):
    priv, _pub = keypair()
    return compile_scenario(yaml_path, out_dir, priv)


def _read_manifest(out_dir):
    with open(os.path.join(out_dir, "manifest.signed.json")) as f:
        return json.load(f)


def test_readme_relative_inside_scenario_dir_compiles(tmp_path):
    scen = tmp_path / "scen"
    scen.mkdir()
    (scen / "handbook.md").write_text("Welcome to the op.\n", encoding="utf-8")
    yaml_path = _write_scenario(str(scen), {"title": "T", "readme": "handbook.md"})
    out = _compile(yaml_path, str(tmp_path / "out"))
    manifest = _read_manifest(str(tmp_path / "out"))
    assert manifest["theme"]["readme_text"] == "Welcome to the op.\n"


def test_readme_absolute_inside_scenario_dir_compiles(tmp_path):
    # Absolute paths that stay inside the scenario directory remain valid.
    scen = tmp_path / "scen"
    scen.mkdir()
    handbook = scen / "handbook.md"
    handbook.write_text("Welcome to the op.\n", encoding="utf-8")
    yaml_path = _write_scenario(str(scen), {"title": "T", "readme": str(handbook)})
    out = _compile(yaml_path, str(tmp_path / "out"))
    manifest = _read_manifest(str(tmp_path / "out"))
    assert manifest["theme"]["readme_text"] == "Welcome to the op.\n"


def test_readme_dotdot_traversal_rejected(tmp_path):
    scen = tmp_path / "scen"
    scen.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET", encoding="utf-8")
    yaml_path = _write_scenario(str(scen), {"title": "T", "readme": "../secret.txt"})
    with pytest.raises(ValueError, match="must resolve inside the scenario directory"):
        _compile(yaml_path, str(tmp_path / "out"))
    # Nothing may have been written.
    assert not (tmp_path / "out" / "manifest.signed.json").exists()


def test_readme_absolute_outside_scenario_dir_rejected(tmp_path):
    scen = tmp_path / "scen"
    scen.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET", encoding="utf-8")
    yaml_path = _write_scenario(str(scen), {"title": "T", "readme": str(secret)})
    with pytest.raises(ValueError, match="must resolve inside the scenario directory"):
        _compile(yaml_path, str(tmp_path / "out"))


def test_logo_dotdot_traversal_rejected(tmp_path):
    scen = tmp_path / "scen"
    scen.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET", encoding="utf-8")
    yaml_path = _write_scenario(str(scen), {"title": "T", "logo": "../secret.txt"})
    with pytest.raises(ValueError, match="must resolve inside the scenario directory"):
        _compile(yaml_path, str(tmp_path / "out"))


def test_logo_absolute_outside_scenario_dir_rejected(tmp_path):
    scen = tmp_path / "scen"
    scen.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET", encoding="utf-8")
    yaml_path = _write_scenario(str(scen), {"title": "T", "logo": str(secret)})
    with pytest.raises(ValueError, match="must resolve inside the scenario directory"):
        _compile(yaml_path, str(tmp_path / "out"))


def test_symlink_escaping_scenario_dir_rejected(tmp_path):
    scen = tmp_path / "scen"
    scen.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET", encoding="utf-8")
    os.symlink(secret, scen / "link.txt")
    yaml_path = _write_scenario(str(scen), {"title": "T", "readme": "link.txt"})
    with pytest.raises(ValueError, match="must resolve inside the scenario directory"):
        _compile(yaml_path, str(tmp_path / "out"))


def test_logo_inside_scenario_dir_still_embedded(tmp_path):
    scen = tmp_path / "scen"
    scen.mkdir()
    (scen / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    yaml_path = _write_scenario(str(scen), {"title": "T", "logo": "logo.png"})
    out = _compile(yaml_path, str(tmp_path / "out"))
    manifest = _read_manifest(str(tmp_path / "out"))
    assert base64.b64decode(manifest["theme"]["logo_b64"]) == b"\x89PNG\r\n\x1a\nfake"


def test_sibling_directory_prefix_not_confused(tmp_path):
    # "scen-evil" shares a string prefix with "scen" but is not inside it.
    scen = tmp_path / "scen"
    scen.mkdir()
    evil = tmp_path / "scen-evil"
    evil.mkdir()
    (evil / "secret.txt").write_text("TOPSECRET", encoding="utf-8")
    yaml_path = _write_scenario(str(scen), {"title": "T", "readme": "../scen-evil/secret.txt"})
    with pytest.raises(ValueError, match="must resolve inside the scenario directory"):
        _compile(yaml_path, str(tmp_path / "out"))
