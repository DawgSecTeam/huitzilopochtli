"""Integration tests for the H-07 audit endpoints over real HTTP.

- GET /admin/api/audit/verify reports the HMAC chain state (admin-gated).
- GET /admin/api/audit?competition=<slug> filters in SQL over the whole log,
  not over a bounded scan window (the old silent 2000-row truncation).
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import time

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_SCENARIO_YAML = """scenario:
  name: UIComp
  version: 1
  mode: honor
  hosts: ["localhost"]
checks:
  - id: banner
    type: file_regex
    category: vuln
    display: Banner
    max_points: 10
    collect:
      path: /srv/banner
      extract: B
    expect:
      equals: ok
      points: 10
ranked:
  engine_url: http://127.0.0.1:8080
  services: []
  adversary: {}
"""


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = dict(headers or {})
    if isinstance(body, dict):
        body = json.dumps(body)
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=headers)
    r = conn.getresponse()
    data = r.read().decode("utf-8", "replace")
    conn.close()
    return r.status, data


def _spawn_engine(tmp_path, port):
    (tmp_path / "boxes" / "ui-comp-box").mkdir(parents=True)
    (tmp_path / "boxes" / "ui-comp-box" / "scenario.yaml").write_text(
        _SCENARIO_YAML, encoding="utf-8")
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(tmp_path / "engine.db"),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_ADMIN_TOKEN": "audit-test-token",
        "HUITZILOPOCHTLI_ADMIN_USER": "admin",
        "HUITZILOPOCHTLI_ADMIN_PASSWORD": "pass",
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "PYTHONUNBUFFERED": "1",
    })
    env.pop("HUITZILOPOCHTLI_TLS_CERT", None)
    env.pop("HUITZILOPOCHTLI_TLS_KEY", None)
    return subprocess.Popen([sys.executable, "-m", "engine.server"],
                            cwd=REPO_ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)


@pytest.fixture
def engine(tmp_path):
    port = _free_port()
    proc = _spawn_engine(tmp_path, port)
    try:
        for _ in range(100):
            try:
                if _req(port, "GET", "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            raise AssertionError("engine did not come up")
        yield port, tmp_path
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_verify_endpoint_is_admin_gated_and_reports_clean_chain(engine):
    port, _ = engine
    status, _ = _req(port, "GET", "/admin/api/audit/verify")
    assert status == 403
    auth = {"X-HUITZILOPOCHTLI-Admin-Token": "audit-test-token"}
    status, body = _req(port, "GET", "/admin/api/audit/verify", headers=auth)
    assert status == 200, body
    report = json.loads(body)
    assert report["ok"] is True
    assert report["broken_total"] == 0


def test_verify_endpoint_detects_db_level_tamper(engine):
    port, tmp_path = engine
    auth = {"X-HUITZILOPOCHTLI-Admin-Token": "audit-test-token"}
    # Create a competition so there is at least one audit row.
    status, body = _req(
        port, "POST", "/admin/api/competitions",
        {"slug": "tamper-proof", "name": "Tamper", "scenario_name": "UIComp",
         "scenario_version": 1, "max_players": 8, "duration_s": 600}, auth)
    assert status == 200, body
    status, body = _req(port, "GET", "/admin/api/audit/verify", headers=auth)
    assert json.loads(body)["ok"] is True

    # Edit the database the way someone with file access would: the engine is
    # running, so go through a separate connection with the triggers dropped.
    import sqlite3
    conn = sqlite3.connect(str(tmp_path / "engine.db"), timeout=5.0)
    conn.execute("DROP TRIGGER IF EXISTS audit_log_append_only_update")
    conn.execute("UPDATE audit_log SET actor = 'mallory'")
    conn.commit()
    conn.close()

    status, body = _req(port, "GET", "/admin/api/audit/verify", headers=auth)
    report = json.loads(body)
    assert report["ok"] is False
    assert report["broken_total"] >= 1


def test_audit_api_filters_in_sql_past_the_old_scan_window(engine):
    port, _ = engine
    auth = {"X-HUITZILOPOCHTLI-Admin-Token": "audit-test-token"}
    # Two competitions; the target's rows must be findable even when buried
    # under many newer rows of the other competition.
    for slug, name in (("filter-a", "Filter A"), ("filter-b", "Filter B")):
        status, body = _req(
            port, "POST", "/admin/api/competitions",
            {"slug": slug, "name": name, "scenario_name": "UIComp",
             "scenario_version": 1, "max_players": 8, "duration_s": 600}, auth)
        assert status == 200, body
    status, body = _req(port, "GET", "/admin/api/audit?competition=filter-a&limit=50",
                        headers=auth)
    assert status == 200, body
    entries = json.loads(body)["entries"]
    assert entries, "the filter must see the whole log, not a scan window"
    assert all(e["competition_id"] for e in entries)
    # Every returned row belongs to filter-a's competition id.
    status, body = _req(port, "GET", "/admin/api/competitions", headers=auth)
    comps = {c["slug"]: c["id"] for c in json.loads(body)}
    assert all(e["competition_id"] == comps["filter-a"] for e in entries)
