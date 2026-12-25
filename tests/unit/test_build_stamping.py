"""P2 #24: engine bundle build stamping fails hard.

packaging/build_engine_bundle.py used to stamp "unknown" when git HEAD could
not be resolved, so a mis-built bundle deployed looking like any other build.
It now refuses the build with a clear message instead.
"""
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "build_engine_bundle", ROOT / "packaging" / "build_engine_bundle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def beb():
    return _load_module()


def test_git_failure_refuses_the_build(beb, monkeypatch):
    def boom(*args, **kwargs):
        raise OSError("git not found")
    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(SystemExit, match="build stamping failed"):
        beb._git_commit()


def test_git_error_exit_refuses_the_build(beb, monkeypatch):
    def failed(*args, **kwargs):
        raise subprocess.CalledProcessError(128, ["git"])
    monkeypatch.setattr(subprocess, "run", failed)
    with pytest.raises(SystemExit, match="build stamping failed"):
        beb._git_commit()


def test_empty_commit_refuses_the_build(beb, monkeypatch):
    class Result:
        stdout = ""
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Result())
    with pytest.raises(SystemExit, match="returned empty"):
        beb._git_commit()


def test_real_checkout_stamps_the_head_commit(beb):
    commit = beb._git_commit()
    assert len(commit) == 40 and all(c in "0123456789abcdef" for c in commit)


def test_bundle_carries_a_real_build_stamp(beb, tmp_path):
    out = tmp_path / "engine.tar.gz"
    beb.build(str(out))
    import json
    import tarfile
    with tarfile.open(out) as tf:
        info = json.load(tf.extractfile("build_info.json"))
    assert info["commit"] == beb._git_commit()
    assert info["commit"] != "unknown"
    assert info["source"] == "bundle"
