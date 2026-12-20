"""Unit tests for boxbuilder.vulndb against a fake vulndb-cli (a generated, stateful
`python3 -m vulndb_cli`) — no real vulndb-ui/MySQL/MinIO needed.

boxbuilder/vulndb.py now shells out to vulndb-cli instead of doing raw HTTP, so the test double
is a fake CLI package (install_fake_vulndb_cli) rather than a fake HTTP server. It exercises
ensure_configuration/ensure_attachment's idempotency and content-addressing logic offline.
"""
import json
import os

import pytest

from boxbuilder import vulndb
from tests.integration.boxbuilder._fakes import install_fake_vulndb_cli


@pytest.fixture
def fake_vulndb(tmp_path, monkeypatch):
    """Install the fake vulndb-cli; yield (base_url, state_file_path). base_url is ignored by
    the fake but threaded through so resolve_vulndb_url stays in the call path."""
    monkeypatch.delenv("VULNDB_UI_URL", raising=False)
    state_file = install_fake_vulndb_cli(tmp_path, monkeypatch)
    yield "http://fake.invalid", state_file


def _state(state_file):
    return json.loads(state_file.read_text())


_DEFINITION = {
    "name": "theme-motd", "description": "test", "platform": "linux",
    "category": "misconfiguration", "type": "command", "run_as": "root",
    "script": "#!/bin/sh\nexit 0\n", "depends_on": [],
}


def test_resolve_vulndb_url_precedence(monkeypatch):
    monkeypatch.delenv("VULNDB_UI_URL", raising=False)
    assert vulndb.resolve_vulndb_url() == "http://127.0.0.1:3000"
    monkeypatch.setenv("VULNDB_UI_URL", "http://192.0.2.5:3000")
    assert vulndb.resolve_vulndb_url() == "http://192.0.2.5:3000"
    assert vulndb.resolve_vulndb_url("http://explicit:9000") == "http://explicit:9000"


def test_run_vulndb_cli_accepts_pretty_printed_json(monkeypatch, tmp_path):
    """Pretty-printed (multi-line) JSON output still parses via the
    last-line/full-output fallback. Drives a real fake CLI subprocess —
    the capture path is bounded_proc.run_capped, not a mockable run()."""
    vdir = tmp_path / "vulndb-cli"
    pkg = vdir / "vulndb_cli"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text("# marker for resolve_vulndb_cli_dir\n")
    (pkg / "__main__.py").write_text(
        "import json\nprint(json.dumps([{'name': 'example'}], indent=2))\n"
    )
    monkeypatch.setattr(vulndb, "resolve_vulndb_cli_dir",
                        lambda explicit=None: str(vdir))
    assert vulndb._run_vulndb_cli(["list", "--json"], "http://catalog") == [
        {"name": "example"}
    ]


def test_resolve_vulndb_cli_dir_missing_raises(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNDB_CLI_DIR", str(tmp_path / "nope"))
    with pytest.raises(vulndb.VulndbError, match="vulndb-cli repo not found"):
        vulndb.resolve_vulndb_cli_dir()


def test_load_seed_definition_all_four_present():
    for name in ("theme-wallpaper", "theme-motd", "theme-readme", "theme-shortcuts"):
        d = vulndb.load_seed_definition(name)
        assert d["name"] == name
        assert d["type"] == "command"
        assert d["run_as"] == "root"
        assert d["script"].startswith("#!/bin/sh")


def test_vuln_seed_definitions_present_and_valid():
    names = {
        "insecure-file-mode", "passwordless-sudo", "malicious-factory-users",
        "unauthorized-admin-user", "service-account-shell", "hidden-cron-persistence",
        "polyglot-media", "malicious-autostart", "malicious-systemd-service",
    }
    for name in names:
        d = vulndb.load_vuln_seed_definition(name)
        assert d["name"] == name
        assert d["platform"] == "linux"
        assert d["type"] == "command"
        assert d["run_as"] == "root"
        assert d["script"].startswith("#!/bin/sh")
        assert isinstance(d["depends_on"], list)


def test_ensure_vuln_seeds_only_selected_and_idempotent(fake_vulndb):
    base_url, state_file = fake_vulndb
    selected = [
        "insecure-file-mode",
        {"name": "passwordless-sudo", "vars": {"unused": "test"}},
        "passwordless-sudo",
        "not-a-bundled-seed",
    ]
    assert vulndb.ensure_vuln_seeds(base_url, selected) == [
        "insecure-file-mode", "passwordless-sudo",
    ]
    assert vulndb.ensure_vuln_seeds(base_url, selected) == [
        "insecure-file-mode", "passwordless-sudo",
    ]
    rows = json.loads(state_file.read_text())["configurations"]
    assert [row["name"] for row in rows] == ["insecure-file-mode", "passwordless-sudo"]


def test_list_configurations_empty(fake_vulndb):
    base_url, _ = fake_vulndb
    assert vulndb.list_configurations(base_url) == []


def test_create_configuration(fake_vulndb):
    base_url, _ = fake_vulndb
    row = vulndb.create_configuration(base_url, _DEFINITION)
    assert row["id"] == 1
    assert row["name"] == "theme-motd"


def test_ensure_configuration_idempotent(fake_vulndb):
    base_url, state_file = fake_vulndb
    c1 = vulndb.ensure_configuration(base_url, _DEFINITION)
    c2 = vulndb.ensure_configuration(base_url, _DEFINITION)
    assert c1["id"] == c2["id"]
    assert len(_state(state_file)["configurations"]) == 1


def test_ensure_configuration_never_overwrites_existing(fake_vulndb):
    base_url, state_file = fake_vulndb
    vulndb.ensure_configuration(base_url, _DEFINITION)
    modified = dict(_DEFINITION, script="#!/bin/sh\necho different\n")
    vulndb.ensure_configuration(base_url, modified)
    state = _state(state_file)
    assert len(state["configurations"]) == 1
    assert state["configurations"][0]["script"] == _DEFINITION["script"]


def test_ensure_configuration_sync_updates_drifted_row(fake_vulndb):
    """sync=True converges a row whose stored content drifted from the bundled seed --
    the reason theme seeds pass it: without it, a seed edit never ships (the catalog
    keeps executing the old script forever)."""
    base_url, state_file = fake_vulndb
    vulndb.ensure_configuration(base_url, _DEFINITION)
    modified = dict(_DEFINITION, script="#!/bin/sh\necho v2\n")
    row = vulndb.ensure_configuration(base_url, modified, sync=True)
    state = _state(state_file)
    assert len(state["configurations"]) == 1
    assert state["configurations"][0]["script"] == modified["script"]
    assert row["script"] == modified["script"]


def test_ensure_configuration_sync_noop_when_in_sync(fake_vulndb):
    base_url, state_file = fake_vulndb
    vulndb.ensure_configuration(base_url, _DEFINITION)
    vulndb.ensure_configuration(base_url, _DEFINITION, sync=True)
    state = _state(state_file)
    assert len(state["configurations"]) == 1
    assert state["configurations"][0]["script"] == _DEFINITION["script"]


def test_ensure_configuration_sync_preserves_attachments(fake_vulndb, tmp_path):
    """Attachments are never seed content: a synced update must keep them intact."""
    base_url, state_file = fake_vulndb
    config = vulndb.ensure_configuration(base_url, _DEFINITION)
    f = tmp_path / "wallpaper.png"
    f.write_bytes(b"bytes")
    vulndb.ensure_attachment(base_url, config, str(f))
    drifted = dict(_DEFINITION, description="updated description")
    row = vulndb.ensure_configuration(base_url, drifted, sync=True)
    state = _state(state_file)
    assert state["configurations"][0]["description"] == "updated description"
    assert len(row["attachments"]) == 1


def test_seed_drift_ignores_attachments():
    existing = dict(_DEFINITION, attachments=[{"id": 1, "original_name": "x"}])
    assert vulndb._seed_drift(existing, _DEFINITION) is False
    assert vulndb._seed_drift(dict(_DEFINITION, script="other"), _DEFINITION) is True


def test_ensure_attachment_uploads_and_returns_content_addressed_filename(fake_vulndb, tmp_path):
    base_url, _ = fake_vulndb
    config = vulndb.ensure_configuration(base_url, vulndb.load_seed_definition("theme-wallpaper"))
    f = tmp_path / "wallpaper.png"
    f.write_bytes(b"some wallpaper bytes")

    filename = vulndb.ensure_attachment(base_url, config, str(f))
    assert filename.endswith("-wallpaper.png")
    assert len(filename.split("-", 1)[0]) == 16


def test_ensure_attachment_idempotent_same_content(fake_vulndb, tmp_path):
    base_url, _ = fake_vulndb
    config = vulndb.ensure_configuration(base_url, vulndb.load_seed_definition("theme-wallpaper"))
    f = tmp_path / "wallpaper.png"
    f.write_bytes(b"identical bytes")

    filename1 = vulndb.ensure_attachment(base_url, config, str(f))
    refreshed = vulndb.list_configurations(base_url)
    row = [c for c in refreshed if c["name"] == "theme-wallpaper"][0]
    filename2 = vulndb.ensure_attachment(base_url, row, str(f))

    assert filename1 == filename2
    assert len(row["attachments"]) == 1


def test_ensure_attachment_different_content_uploads_new(fake_vulndb, tmp_path):
    base_url, _ = fake_vulndb
    config = vulndb.ensure_configuration(base_url, vulndb.load_seed_definition("theme-wallpaper"))
    f1 = tmp_path / "a.png"
    f1.write_bytes(b"content one")
    f2 = tmp_path / "b.png"
    f2.write_bytes(b"content two, totally different")

    name1 = vulndb.ensure_attachment(base_url, config, str(f1))
    refreshed = vulndb.list_configurations(base_url)
    row = [c for c in refreshed if c["name"] == "theme-wallpaper"][0]
    name2 = vulndb.ensure_attachment(base_url, row, str(f2))

    assert name1 != name2
    refreshed2 = vulndb.list_configurations(base_url)
    row2 = [c for c in refreshed2 if c["name"] == "theme-wallpaper"][0]
    assert len(row2["attachments"]) == 2


def test_load_seed_definition_rejects_non_basename_names():
    """#24/#29: a seed name with ../ or an absolute path must never read
    outside the bundled seed directory."""
    for bad in ("../evil", "../../etc/passwd", "/etc/passwd", "..", ".",
                "a/b", ""):
        with pytest.raises(vulndb.VulndbError, match="basename"):
            vulndb.load_seed_definition(bad)
    if os.sep == "\\":  # backslash is only a path separator on Windows
        with pytest.raises(vulndb.VulndbError, match="basename"):
            vulndb.load_seed_definition("..\\evil")


def test_load_seed_definition_contains_traversal_tmp(tmp_path):
    """A file outside the seed dir that declares the traversal name must not
    be loadable through it (the old code read it and passed the name check)."""
    seed_dir = tmp_path / "a" / "b"
    seed_dir.mkdir(parents=True)
    evil = tmp_path / "a" / "evil.json"
    evil.write_text(json.dumps({"name": "../evil", "script": "#!/bin/sh\n"}))
    with pytest.raises(vulndb.VulndbError):
        vulndb.load_seed_definition("../evil", seed_dir=str(seed_dir))


def test_load_seed_definition_rejects_symlink_escape(tmp_path):
    """realpath containment: a seed file that is a symlink pointing outside
    the seed dir is refused even though its name is a plain basename."""
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"name": "link", "script": "x"}))
    os.symlink(outside, seed_dir / "link.json")
    with pytest.raises(vulndb.VulndbError, match="escapes"):
        vulndb.load_seed_definition("link", seed_dir=str(seed_dir))


def test_has_seed_predicates_false_for_invalid_names():
    for bad in ("../evil", "/etc/passwd", "..", "a/b", ""):
        assert vulndb.has_vuln_seed(bad) is False
        assert vulndb.has_theme_seed(bad) is False
    assert vulndb.has_vuln_seed("insecure-file-mode") is True
    assert vulndb.has_theme_seed("theme-motd") is True


def test_ensure_vuln_seeds_skips_invalid_names(fake_vulndb):
    """Traversal/absolute configuration names are ignored, not resolved
    against the filesystem outside the seed dir."""
    base_url, state_file = fake_vulndb
    ensured = vulndb.ensure_vuln_seeds(
        base_url, ["../evil", "/etc/passwd", "insecure-file-mode"])
    assert ensured == ["insecure-file-mode"]
    rows = json.loads(state_file.read_text())["configurations"]
    assert [row["name"] for row in rows] == ["insecure-file-mode"]


def test_upload_attachment_rejects_escaping_filenames(fake_vulndb, tmp_path):
    """#30: the staged filename must stay inside the mkdtemp staging dir —
    '../x', absolute paths and '.'/'..' are refused before any bytes move."""
    base_url, _ = fake_vulndb
    config = vulndb.ensure_configuration(base_url, _DEFINITION)
    src = tmp_path / "payload.bin"
    src.write_bytes(b"x")
    for bad in ("../evil.bin", "/tmp/evil.bin", "..", ".", "a/b", ""):
        with pytest.raises(vulndb.VulndbError, match="basename"):
            vulndb.upload_attachment(base_url, config, str(src), bad)
    assert not (tmp_path / "evil.bin").exists()


def test_upload_attachment_accepts_plain_basename(fake_vulndb, tmp_path):
    base_url, state_file = fake_vulndb
    config = vulndb.ensure_configuration(base_url, _DEFINITION)
    src = tmp_path / "payload.bin"
    src.write_bytes(b"x")
    att = vulndb.upload_attachment(base_url, config, str(src), "payload.bin")
    assert att["original_name"] == "payload.bin"


def _install_noisy_vulndb_cli(tmp_path, nbytes=100000):
    """A fake vulndb-cli that emits `nbytes` on stdout."""
    vdir = tmp_path / "vulndb-cli"
    pkg = vdir / "vulndb_cli"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text("# marker for resolve_vulndb_cli_dir\n")
    (pkg / "__main__.py").write_text(f"print('y' * {nbytes})\n")
    return str(vdir)


def test_run_vulndb_cli_rejects_output_over_the_capture_limit(tmp_path, monkeypatch):
    """#138: same unbounded-capture issue as nakon (#137) — output over the
    cap must fail closed instead of buffering without limit."""
    vdir = _install_noisy_vulndb_cli(tmp_path)
    monkeypatch.setattr(vulndb, "resolve_vulndb_cli_dir",
                        lambda explicit=None: vdir)
    monkeypatch.setattr(vulndb, "_OUTPUT_LIMIT_BYTES", 1024)
    with pytest.raises(vulndb.VulndbError, match="output capture limit"):
        vulndb._run_vulndb_cli(["list", "--json"], "http://catalog")


def test_run_vulndb_cli_output_under_the_limit_still_parses(tmp_path, monkeypatch):
    vdir = _install_noisy_vulndb_cli(tmp_path, nbytes=100)
    monkeypatch.setattr(vulndb, "resolve_vulndb_cli_dir",
                        lambda explicit=None: vdir)
    monkeypatch.setattr(vulndb, "_OUTPUT_LIMIT_BYTES", 65536)
    # 100 y's is not JSON -> unparseable-output error, proving the small
    # output flowed through the bounded capture path.
    with pytest.raises(vulndb.VulndbError, match="unparseable JSON"):
        vulndb._run_vulndb_cli(["list", "--json"], "http://catalog")
