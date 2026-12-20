"""Behavioral tests for the shell scripts embedded in boxbuilder's bundled
vulndb vuln seeds (boxbuilder/vulndb_vuln_configs/*.json).

Each script is extracted from its seed JSON, its absolute target paths
rewritten into a tmp dir, and executed with `sh` under a stubbed systemctl
— no root, no real apache/cron, no real services touched.
"""
import os
import stat
import subprocess

from boxbuilder import vulndb


def _load_script(name: str) -> str:
    return vulndb.load_vuln_seed_definition(name)["script"]


def _run(script: str, env: dict, tmp_path) -> subprocess.CompletedProcess:
    """Run a seed script with a stub `systemctl` first on PATH (the scripts
    guard their systemctl calls with `command -v` + `|| true`, but the stub
    keeps the test hermetic)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "systemctl"
    stub.write_text("#!/bin/sh\nexit 0\n")
    stub.chmod(0o755)
    full_env = dict(os.environ)
    full_env.update(env)
    full_env["PATH"] = str(bin_dir) + os.pathsep + full_env.get("PATH", "")
    return subprocess.run(["sh", "-c", script], env=full_env,
                          capture_output=True, text=True, timeout=60)


def _apache_site_script(tmp_path):
    """apache-site's script with /var/www/html and /etc/apache2 redirected
    into tmp_path. Returns (script, www_dir)."""
    script = _load_script("apache-site")
    www = tmp_path / "www"
    script = script.replace("/var/www/html", str(www))
    script = script.replace("/etc/apache2", str(tmp_path / "apache2"))
    return script, www


def test_apache_site_title_is_html_escaped(tmp_path):
    """#145: SITE_TITLE is interpolated into the served page; unescaped, a
    title containing markup is stored XSS on the box."""
    script, www = _apache_site_script(tmp_path)
    proc = _run(script, {"SITE_TITLE": "<script>alert(1)</script>"}, tmp_path)
    assert proc.returncode == 0, proc.stderr
    html = (www / "index.html").read_text()
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_apache_site_escapes_quotes_and_ampersands(tmp_path):
    script, www = _apache_site_script(tmp_path)
    proc = _run(script, {"SITE_TITLE": 'a & b "c" <d> \'e\''}, tmp_path)
    assert proc.returncode == 0, proc.stderr
    html = (www / "index.html").read_text()
    assert "a &amp; b &quot;c&quot; &lt;d&gt; &#39;e&#39;" in html


def test_apache_site_benign_title_passes_through_unchanged(tmp_path):
    script, www = _apache_site_script(tmp_path)
    title = "Coyolxauhqui Ridge Solar Observatory - Seeing Conditions"
    proc = _run(script, {"SITE_TITLE": title}, tmp_path)
    assert proc.returncode == 0, proc.stderr
    html = (www / "index.html").read_text()
    assert f"<title>{title}</title>" in html
    assert f"<h1>{title}</h1>" in html


def _cron_d_script(tmp_path):
    """cron-d-persistence's script with /etc/cron.d redirected into
    tmp_path. Returns (script, cron_d_dir). The dir is created because
    /etc/cron.d exists on a real target; the script never makes it."""
    script = _load_script("cron-d-persistence")
    cron_d = tmp_path / "cron.d"
    cron_d.mkdir(exist_ok=True)
    script = script.replace("/etc/cron.d", str(cron_d))
    return script, cron_d


def test_cron_d_rejects_traversal_cron_file(tmp_path):
    """#147: CRON_FILE with ../, an absolute path, or '.'/'..' must be
    refused — otherwise the root-owned cron entry lands outside
    /etc/cron.d (e.g. /etc/cron.d/../cron.daily style escapes)."""
    script, cron_d = _cron_d_script(tmp_path)
    payload = tmp_path / "payload.sh"
    for bad in ("../escaped", "/tmp/escaped", "..", ".", "a/b"):
        proc = _run(script, {"CRON_FILE": bad, "SCHEDULE": "@reboot",
                             "PAYLOAD_PATH": str(payload)}, tmp_path)
        assert proc.returncode != 0, f"CRON_FILE={bad!r} was accepted"
        assert "plain basename" in proc.stderr
    assert not (tmp_path / "escaped").exists()
    assert not (tmp_path / "tmp" / "escaped").exists()


def test_cron_d_accepts_plain_basename(tmp_path):
    script, cron_d = _cron_d_script(tmp_path)
    payload = tmp_path / "payload.sh"
    proc = _run(script, {"CRON_FILE": "myjob", "SCHEDULE": "*/5 * * * *",
                         "PAYLOAD_PATH": str(payload)}, tmp_path)
    assert proc.returncode == 0, proc.stderr
    entry = cron_d / "myjob"
    assert entry.exists()
    content = entry.read_text()
    assert "*/5 * * * *" in content
    assert str(payload) in content
    assert stat.S_IMODE(entry.stat().st_mode) == 0o600
    assert stat.S_IMODE(payload.stat().st_mode) == 0o755
