#!/usr/bin/env python3
"""Build a versioned engine deployment tarball (stdlib only).

Usage: python3 packaging/build_engine_bundle.py [OUT] — bundles common/,
engine/ and the committed boxes/ (the engine parses scenarios itself) plus a
build_info.json stamp the admin dashboard reports.
"""
import datetime
import io
import json
import os
import subprocess
import sys
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _box_permissions(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    """The engine's unprivileged service user reads boxes/. A 0700 dir (easy
    with a restrictive umask) would survive into /opt and silently hide the
    scenario, so normalize boxes/ to world-readable."""
    if ti.name == "boxes" or ti.name.startswith("boxes/"):
        ti.mode = 0o755 if ti.isdir() else 0o644
    return ti


def _git_commit() -> str:
    """Resolve the commit the bundle is stamped with.

    Fail hard (P2 #24): a bundle stamped "unknown" deploys looking like any
    other build — /health and the admin dashboard would report an unknown
    commit while the operator believes they are running the reviewed tree.
    Better to refuse the build than to ship an unattributable bundle.
    """
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                             capture_output=True, text=True, timeout=10,
                             check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(
            f"build stamping failed: cannot resolve git HEAD in {ROOT}: {exc}\n"
            "build the bundle from a git checkout, or stamp build_info.json "
            "by hand before packaging")
    commit = out.stdout.strip()
    if not commit:
        raise SystemExit(
            f"build stamping failed: git rev-parse HEAD returned empty in {ROOT}")
    return commit


def _build_info_entry() -> tuple:
    payload = json.dumps({
        "commit": _git_commit(),
        "built_at": datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds"),
        "source": "bundle",
    }).encode()
    ti = tarfile.TarInfo("build_info.json")
    ti.size = len(payload)
    ti.mode = 0o644
    ti.mtime = int(time.time())
    return ti, io.BytesIO(payload)


def build(out: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with tarfile.open(out, "w:gz") as tf:
        ti, payload = _build_info_entry()
        tf.addfile(ti, payload)
        for name in ("common", "engine", "boxes"):
            path = os.path.join(ROOT, name)
            if not os.path.isdir(path):
                continue
            for dirpath, dirnames, filenames in os.walk(path):
                # Never ship working-tree build outputs: boxes/*/artifacts*/
                # hold authoring keys and compiled rubrics.
                dirnames[:] = [d for d in dirnames
                               if d != "__pycache__" and not d.startswith("artifacts")
                               and not d.startswith(".")]
                rel = os.path.relpath(dirpath, ROOT)
                tf.add(dirpath, arcname=rel, recursive=False,
                       filter=_box_permissions)
                for fn in filenames:
                    if fn.endswith(".pyc"):
                        continue
                    full = os.path.join(dirpath, fn)
                    tf.add(full, arcname=os.path.join(rel, fn),
                           filter=_box_permissions)
    return out


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "dist", "huitzilopochtli-engine.tar.gz")
    print(build(out))
