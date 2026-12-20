"""End-to-end HTTP test for the ranked competition surface.

Real engine subprocess + real sqlite DB + a tiny fake workshop portal. Covers
the public join page, the signed /join endpoint, check-in scoring/leaderboard,
and admin start/end through the token API.
"""
import base64
import dataclasses
import http.client
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from engine.claims import console_link
from common import canon
from common.crypto import signing
from common.schema import Bundle, CollectorStatus, Evidence, SCHEMA_VERSION
from common.version import AGENT_VERSION

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADMIN = "admin-token"


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _http(method, url, body=None, headers=None):
    data = None
    if body is not None:
        if isinstance(body, dict):
            data = json.dumps(body).encode()
            headers = {**(headers or {}), "Content-Type": "application/json"}
        else:
            data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _http_req(port, method, path, body=None, headers=None):
    """Raw request that does not follow redirects and returns headers, for
    flows that must observe the 303 + Set-Cookie (e.g. two-step admin login)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=dict(headers or {}))
    r = conn.getresponse()
    data = r.read().decode("utf-8", "replace")
    hdrs = dict(r.getheaders())
    conn.close()
    return r.status, data, hdrs


def _wait_claim_url(base, player_id, want, timeout=15.0, headers=None):
    """Poll the public claim status API until the claim lands."""
    deadline = time.time() + timeout
    body = ""
    while time.time() < deadline:
        status, body = _http(
            "GET", f"{base}/api/public/join/{player_id}/status",
            headers=headers)
        if status == 200:
            state = json.loads(body)
            if state.get("claim_url") == console_link(player_id, want):
                return state
        time.sleep(0.2)
    raise AssertionError(f"claim_url never reached {want!r}: {body!r}")


def _wait_db(db, sql, params, column, timeout=15.0):
    """Poll the engine DB until ``column`` of the single matching row is set."""
    deadline = time.time() + timeout
    row = None
    while time.time() < deadline:
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        row = conn.execute(sql, params).fetchone()
        conn.close()
        if row is not None and row[column]:
            return row
        time.sleep(0.2)
    raise AssertionError(f"{column} never appeared for {sql} {params}")


class _Workshop(BaseHTTPRequestHandler):
    requests = []
    counter = 0
    fail_claims = 0
    claim_delay = 0.0
    defer_claims = False
    pools = []
    vms = []

    def log_message(self, *a):
        pass

    def _reply(self, status, payload):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _admin(self):
        expected = "Basic " + base64.b64encode(b"admin:portal-pw").decode()
        return self.headers.get("Authorization", "") == expected

    def do_GET(self):
        if self.path.startswith("/api/redeem/"):
            self._reply(200, {"status": "ready",
                              "open_url": "http://portal.example/r/u1",
                              "url": "http://guac.example/session/abc",
                              "uid": "u1"})
            return
        if self.path == "/api/admin/pools":
            if not self._admin():
                self._reply(403, {"detail": "admin auth required"})
                return
            self._reply(200, list(type(self).pools))
            return
        if self.path == "/api/admin/pool":
            if not self._admin():
                self._reply(403, {"detail": "admin auth required"})
                return
            self._reply(200, list(type(self).vms))
            return
        if self.path.startswith("/api/admin/job/"):
            if not self._admin():
                self._reply(403, {"detail": "admin auth required"})
                return
            self._reply(200, {"id": self.path.rsplit("/", 1)[1],
                              "status": "done", "log": []})
            return
        self._reply(404, {"detail": "not found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = json.loads(raw or b"{}")
        type(self).requests.append((self.path, dict(self.headers), body))
        if self.path.startswith("/api/open/"):
            self._reply(200, {"valid": True, "url": "https://console.example/session",
                              "joined": True})
            return
        if self.path == "/api/admin/destroy":
            if not self._admin():
                self._reply(403, {"detail": "admin auth required"})
                return
            destroyed = set(body.get("vmids", []))
            type(self).vms = [vm for vm in type(self).vms if vm["vmid"] not in destroyed]
            self._reply(200, {"status": "done"})
            return
        if self.path == "/api/admin/provision":
            if not self._admin():
                self._reply(403, {"detail": "admin auth required"})
                return
            code = f"PROV{len(type(self).pools) + 1}"
            type(self).pools.append({
                "code": code, "name": body.get("pool_name"), "available": 0,
                "total": 0, "in_use": 0, "last_used": 0, "count": 1,
                "config": {"template_vm_id": body.get("template_vm_id"),
                           "pool_name": body.get("pool_name"),
                           "pool_code": code},
            })
            self._reply(200, {"job_id": "j1"})
            return
        if self.path == "/api/admin/extend":
            if not self._admin():
                self._reply(403, {"detail": "admin auth required"})
                return
            self._reply(200, {"extended": body.get("vmid")})
            return
        if (self.path.startswith("/api/admin/pools/")
                and self.path.endswith(("/pause", "/resume"))):
            if not self._admin():
                self._reply(403, {"detail": "admin auth required"})
                return
            self._reply(200, {"job_id": "pause-job",
                              "paused_at": body.get("paused_at"),
                              "status": "running"})
            return
        if self.path == "/api/release":
            self._reply(200, {"released": True})
            return
        if self.path == "/api/prebind":
            self._reply(200, {"ok": True})
            return
        if self.path == "/api/claim" and type(self).fail_claims:
            type(self).fail_claims -= 1
            self._reply(503, {"detail": "No VMs available right now."})
            return
        type(self).counter += 1
        uid = f"u{type(self).counter}"
        if type(self).claim_delay:
            time.sleep(type(self).claim_delay)
        if self.path == "/api/claim" and type(self).defer_claims:
            self._reply(200, {"status": "pending", "ticket": uid})
            return
        self._reply(200, {
            "status": "ready",
            "open_url": f"http://portal.example/r/{uid}",
            "url": "http://guac.example/session/abc",
            "uid": uid,
            "expires_at": time.time() + 7200,
        })

    def do_DELETE(self):
        type(self).requests.append((self.path, dict(self.headers), {}))
        if self.path.startswith("/api/admin/pools/"):
            code = self.path.rsplit("/", 1)[1]
            type(self).pools = [p for p in type(self).pools
                                if p["code"] != code]
            self._reply(200, {"removed": True})
            return
        self._reply(404, {"detail": "not found"})


def _rubric():
    return {
        "schema_version": SCHEMA_VERSION, "scenario_name": "HTTPComp",
        "scenario_version": 1,
        "entries": [
            {"check_id": "banner", "category": "vuln",
             "matcher": {"tag": "equals", "value": "ok"}, "points": 10, "sla": None},
            {"check_id": "svc_web", "category": "vuln",
             "matcher": {"tag": "equals", "value": True, "field": "open"},
             "points": 0,
             "sla": {"interval_s": 1, "points_per_interval": 1,
                     "hysteresis_fail_n": 1, "hysteresis_ok_n": 1,
                     "max_intervals_per_checkin": 3}},
        ],
    }


def _services():
    return [{"id": "web", "check_id": "svc_web", "display": "Web",
             "type": "tcp_port", "interval_s": 1, "points_per_interval": 1}]


def _scenario_yaml():
    """Ranked box source equivalent of _rubric() + _services() + pool."""
    import yaml
    return yaml.safe_dump({
        "scenario": {"name": "HTTPComp", "version": 1, "mode": "honor",
                     "hosts": ["localhost"]},
        "checks": [{"id": "banner", "type": "file_regex", "category": "vuln",
                    "display": "Banner", "max_points": 10,
                    "collect": {"path": "/srv/banner", "extract": "B"},
                    "expect": {"equals": "ok", "points": 10}}],
        "ranked": {
            "engine_url": "http://127.0.0.1:8080",
            "services": [{"id": "web", "display": "Web", "type": "tcp_port",
                          "collect": {"host": "127.0.0.1", "port": 80},
                          "expect": {"equals": True, "field": "open"},
                          "interval_s": 1, "points_per_interval": 1,
                          "hysteresis_fail_n": 1, "hysteresis_ok_n": 1,
                          "max_intervals_per_checkin": 3}],
            "adversary": {},
            "pool": {"template_vm_id": 174, "template_vm_access_method": "ssh",
                     "template_vm_username": "sysadmin",
                     "template_vm_password": "asdf", "vm_count": 1},
        },
    })


def test_public_join_signed_join_and_leaderboard(tmp_path):
    port = _free_port()
    workshop_port = _free_port()
    _Workshop.server_port = workshop_port
    _Workshop.requests = []
    _Workshop.counter = 0
    _Workshop.fail_claims = 0
    _Workshop.pools = []
    _Workshop.vms = []
    db = tmp_path / "engine.db"
    boxes = tmp_path / "boxes" / "http-comp-box"
    boxes.mkdir(parents=True)
    (boxes / "scenario.yaml").write_text(_scenario_yaml())
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(db),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_ADMIN_TOKEN": ADMIN,
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_WORKSHOP_URL": f"http://127.0.0.1:{workshop_port}",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "ws-secret",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": "portal-pw",
        "HUITZILOPOCHTLI_CONSOLE_ALLOWED_ORIGINS": "https://console.example",
        "HUITZILOPOCHTLI_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "HUITZILOPOCHTLI_AUTOWARM": "0",
        "PYTHONUNBUFFERED": "1",
    })
    ws = ThreadingHTTPServer(("127.0.0.1", workshop_port), _Workshop)
    threading.Thread(target=ws.serve_forever, daemon=True).start()
    proc = subprocess.Popen([sys.executable, "-m", "engine.server"], cwd=REPO_ROOT,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if _http("GET", base + "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        auth = {"X-HUITZILOPOCHTLI-Admin-Token": ADMIN}
        status, body = _http("POST", base + "/admin/api/competitions", {
            "slug": "http-comp", "name": "HTTP Comp", "scenario_name": "HTTPComp",
            "scenario_version": 1, "max_players": 4, "duration_s": 3600,
        }, auth)
        assert status == 200, body
        comp_id = json.loads(body)["id"]
        status, body = _http("POST", base + f"/admin/api/competitions/{comp_id}/start",
                             {}, auth)
        assert status in (200, 303), body

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", "/c/http-comp/join",
                     body=urllib.parse.urlencode({"name": "Ada"}),
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 303, resp.status
        assert resp.getheader("Location") == "/c/http-comp/me"
        cookie = (resp.getheader("Set-Cookie") or "").split(";", 1)[0]
        assert cookie.startswith("huitz_player=")
        conn.close()

        conn = sqlite3.connect(db); conn.row_factory = sqlite3.Row
        player = conn.execute(
            "SELECT * FROM players WHERE display_name='Ada'").fetchone()
        conn.close()
        assert player is not None
        _wait_claim_url(base, player["player_id"],
                        "http://portal.example/r/u1",
                        headers={"Cookie": cookie})

        status, page = _http("GET", base + "/c/http-comp/join/success",
                             headers={"Cookie": cookie})
        assert status == 200, page
        assert "Ada" in page and "Open my VM" in page
        assert console_link(player["player_id"], "http://portal.example/r/u1") in page
        assert "http://portal.example/r/u1" not in page
        launch = console_link(player["player_id"], "http://portal.example/r/u1")
        status, _, _ = _http_req(port, "GET", launch)
        assert status == 403
        status, _, headers = _http_req(port, "GET", launch, headers={"Cookie": cookie})
        assert status == 303 and headers["Location"] == "https://console.example/session"
        assert "Retry VM setup" not in page
        assert "Starts when your first box joins" in page

        status, page = _http("GET", base + "/", headers={"Cookie": cookie})
        assert status == 200, page
        assert "You're in HTTP Comp" in page
        assert 'class="run-strip"' in page
        assert "Leave competition" in page
        assert "/c/http-comp/leave" in page
        assert "Permanent status link" not in page
        assert "Service uptime" in page and "Web" in page
        assert page.count('class="tick ') == 10
        status, page = _http("GET", base + "/c/http-comp",
                             headers={"Cookie": cookie})
        assert status == 200
        assert "Join this competition" not in page
        assert "You're in this competition" in page

        status, body = _http("POST", base + "/admin/api/competitions", {
            "slug": "other-comp", "name": "Other Comp", "scenario_name": "HTTPComp",
            "scenario_version": 1, "max_players": 4, "duration_s": 3600,
        }, auth)
        assert status == 200, body
        other = json.loads(body)
        status, body = _http("POST", base + f"/admin/api/competitions/{other['id']}/start",
                             {}, auth)
        assert status in (200, 303), body
        status, page = _http("GET", base + "/c/other-comp/join",
                             headers={"Cookie": cookie})
        assert status == 409 and "already in HTTP Comp" in page
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        status, page = _http("POST", base + "/c/other-comp/join",
                             urllib.parse.urlencode({"name": "Ada"}),
                             {**form, "Cookie": cookie})
        assert status == 409 and "already in HTTP Comp" in page
        status, page = _http("POST", base + "/c/other-comp/join",
                             urllib.parse.urlencode({"name": "Ada"}), form)
        assert status == 409 and "already competing in HTTP Comp" in page
        conn = sqlite3.connect(db)
        n = conn.execute("SELECT COUNT(*) FROM players WHERE competition_id = ?",
                         (other["id"],)).fetchone()[0]
        conn.close()
        assert n == 0

        status, page = _http("POST", base + "/c/http-comp/join",
                             urllib.parse.urlencode({"name": "Ada"}), form)
        assert status == 409 and "already reserved in HTTP Comp" in page
        assert "If that is you" in page and "pick a different name" in page
        status, page = _http("POST", base + "/c/http-comp/join",
                             urllib.parse.urlencode({"name": "  ADA  "}), form)
        assert status == 409 and "is already reserved" in page
        status, page = _http("GET", base + "/c/http-comp/join?key=http-key")
        assert status == 200 and "matched case-insensitively" in page

        conn = sqlite3.connect(db); conn.row_factory = sqlite3.Row
        player = conn.execute("SELECT * FROM players WHERE display_name='Ada'").fetchone()
        conn.close()
        assert player is not None and player["join_code_plain"]
        code = player["join_code_plain"]

        claim_reqs = [r for r in _Workshop.requests if r[0] == "/api/claim"]
        assert claim_reqs, _Workshop.requests
        _path, headers, body = claim_reqs[0]
        assert headers.get("X-Huitz-Secret") == "ws-secret"
        assert body["prebind"]["code"] == code
        assert body["prebind"]["back_url"].endswith("/c/http-comp/me")

        prov_reqs = [r for r in _Workshop.requests
                     if r[0] == "/api/admin/provision"]
        assert len(prov_reqs) == 1, _Workshop.requests
        _path, prov_headers, prov_body = prov_reqs[0]
        assert prov_headers.get("Authorization", "").startswith("Basic ")
        assert prov_body["pool_name"].startswith(f"huitz-ranked-{comp_id}-")
        _Workshop.vms = [{"vmid": 901, "pool": "PROV1",
                          "student_id": prov_body["pool_name"] + "-1",
                          "claimed": True, "expired": False}]
        assert prov_body["template_vm_id"] == 174
        assert prov_body["vm_count"] == 1
        assert prov_body["dispenser"] is True and prov_body["private"] is True
        assert body["code"] == "PROV1"

        unauth_status, _ = _http(
            "GET", base + f"/api/public/join/{player['player_id']}/status")
        assert unauth_status == 403
        status, body = _http(
            "GET", base + f"/api/public/join/{player['player_id']}/status",
            headers={"Cookie": cookie})
        assert status == 200, body
        state = json.loads(body)
        assert state["claim_url"] == console_link(player["player_id"], "http://portal.example/r/u1")
        assert state["claim_pending"] is False
        assert state["box_bound"] is False
        assert "join_code" not in state

        conn = sqlite3.connect(db); conn.row_factory = sqlite3.Row
        stored = conn.execute(
            "SELECT value FROM engine_meta WHERE key='server_secret'").fetchone()
        conn.close()
        from engine.claims import player_csrf
        csrf = player_csrf(base64.b64decode(stored["value"]),
                           player["player_id"])
        console_url = state["claim_url"]
        claim_endpoint = base + f"/api/public/join/{player['player_id']}/claim"
        expected = {"csrf": csrf, "expected_url": console_url}
        for _ in range(2):
            status, body = _http(
                "POST", claim_endpoint, urllib.parse.urlencode(expected),
                {**form, "Cookie": cookie, "Accept": "application/json"})
            assert status == 200 and json.loads(body)["ok"], body
        assert sum(r[0] == "/api/release" for r in _Workshop.requests) == 1
        status, fragment = _http("GET", base + "/c/http-comp/me?frag=player-boxes",
                                 headers={"Cookie": cookie})
        assert status == 200
        assert console_link(player["player_id"], "http://portal.example/r/u2") in fragment
        assert fragment.startswith('<div id="player-boxes"') and "<html" not in fragment
        status, _body = _http(
            "POST", base + f"/api/public/join/{player['player_id']}/claim",
            {"csrf": "forged"}, {"Cookie": cookie,
                                  "Accept": "application/json"})
        assert status == 403

        priv, pub = signing.keypair()
        join_body = {
            "join_code": code, "box_id": "box-http-1",
            "public_key": base64.b64encode(pub).decode(),
            "agent_version": AGENT_VERSION, "scenario_name": "HTTPComp",
            "scenario_version": 1,
        }
        sig = signing.sign(priv, canon.canonicalize(join_body))
        status, body = _http("POST", base + "/join", json.dumps(join_body).encode(), {
            "Content-Type": "application/json",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(sig).decode(),
            "X-HUITZILOPOCHTLI-Box": "box-http-1",
        })
        assert status == 200, body

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/c/http-comp/join/success", headers={"Cookie": cookie})
        resp = conn.getresponse()
        page = resp.read().decode()
        assert resp.status == 200 and resp.getheader("Location") is None
        assert "Box joined" in page and "Manual join" not in page
        conn.close()

        ev = [
            Evidence(check_id="chk-001", check_type="file_regex", host_id="localhost",
                     status=CollectorStatus.OK, raw={"matched": "ok", "present": True},
                     reason="ok", collected_monotonic=0.0, collected_wall_claim=0.0),
            Evidence(check_id="svc_web", check_type="tcp_port", host_id="localhost",
                     status=CollectorStatus.OK, raw={"open": True, "error": None},
                     reason="web", collected_monotonic=0.0, collected_wall_claim=0.0),
        ]
        bundle = Bundle(box_id="box-http-1", seq=1, boot_id="b",
                        agent_version=AGENT_VERSION, scenario_name="HTTPComp",
                        scenario_version=1, evidence=ev, created_wall_claim=0.0,
                        schema_version=SCHEMA_VERSION)
        bsig = signing.sign(priv, canon.canonicalize(dataclasses.asdict(bundle)))
        status, body = _http("POST", base + "/checkin", json.dumps(dataclasses.asdict(bundle)).encode(), {
            "Content-Type": "application/json",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(bsig).decode(),
            "X-HUITZILOPOCHTLI-Box": "box-http-1",
        })
        assert status == 200, body
        checkin = json.loads(body)
        assert checkin["score"]["total"] == 10
        assert checkin["rank"] == 1 and checkin["rank_total"] == 1
        assert checkin["run_ends_at"] is not None
        services = {s["check_id"]: s
                    for s in checkin["score"]["sla_status"]}
        assert services["svc_web"]["state"] == "UP"
        assert services["svc_web"]["history"] == ["UP"]

        status, body = _http("GET", base + "/api/public/competitions/http-comp/leaderboard")
        assert status == 200
        board = json.loads(body)
        assert board["leaderboard"][0]["name"] == "Ada"
        assert board["leaderboard"][0]["total"] == 10
        status, page = _http("GET", base + "/c/http-comp")
        assert status == 200 and "Ada" in page
        assert 'data-live=' in page and 'data-remaining=' in page

        status, page = _http("GET", base + "/definitely-not-a-page",
                             headers={"Accept": "text/html,application/xhtml+xml"})
        assert status == 404 and page.startswith("<!doctype html>")
        status, body = _http("GET", base + "/definitely-not-a-page")
        assert status == 404 and json.loads(body)["error"] == "not found"

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", "/c/http-comp/leave",
                     body=urllib.parse.urlencode({"csrf": csrf}),
                     headers={"Content-Type": "application/x-www-form-urlencoded",
                              "Cookie": cookie})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 303
        assert resp.getheader("Location") == "/"
        cleared = (resp.getheader("Set-Cookie") or "")
        assert cleared.startswith("huitz_player=;") and "Max-Age=0" in cleared
        conn.close()
        conn = sqlite3.connect(db)
        row = conn.execute("SELECT status FROM players WHERE player_id = ?",
                           (player["player_id"],)).fetchone()
        conn.close()
        assert row is not None and row[0] == "removed"
        status, body = _http("GET", base + "/api/public/competitions/http-comp/leaderboard")
        assert json.loads(body)["leaderboard"] == []
        status, page = _http("GET", base + "/", headers={"Cookie": cookie})
        assert status == 200 and "You're in HTTP Comp" not in page

        status, body = _http("POST", base + f"/admin/api/competitions/{comp_id}/end", {}, auth)
        assert status in (200, 303), body
        status, body = _http("GET", base + "/api/public/competitions/http-comp")
        assert json.loads(body)["status"] == "ended"
        assert any(r[0] == "/api/admin/pools/PROV1" for r in _Workshop.requests)
        assert any(r[0] == "/api/release" for r in _Workshop.requests)
        assert _Workshop.pools == []

        status, body = _http("POST", base + f"/admin/api/competitions/{other['id']}/delete",
                             {}, auth)
        assert status == 409, body
        status, body = _http("POST", base + f"/admin/api/competitions/{comp_id}/delete",
                             {}, auth)
        assert status == 200, body
        assert json.loads(body)["deleted"] == comp_id
        conn = sqlite3.connect(db)
        assert conn.execute("SELECT COUNT(*) FROM competitions WHERE id = ?",
                            (comp_id,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM players WHERE competition_id = ?",
                            (comp_id,)).fetchone()[0] == 0
        conn.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        ws.shutdown()


def _mb_scenario_yaml(name, template, points):
    import yaml
    return yaml.safe_dump({
        "scenario": {"name": name, "version": 1, "mode": "honor",
                     "hosts": ["localhost"]},
        "checks": [{"id": "banner", "type": "file_regex", "category": "vuln",
                    "display": "Banner", "max_points": points,
                    "collect": {"path": "/srv/banner", "extract": "B"},
                    "expect": {"equals": "ok", "points": points}}],
        "ranked": {
            "engine_url": "http://127.0.0.1:8080",
            "adversary": {},
            "pool": {"template_vm_id": template,
                     "template_vm_access_method": "ssh",
                     "template_vm_username": "sysadmin",
                     "template_vm_password": "asdf", "vm_count": 1},
        },
    })


def test_multibox_competition_http(tmp_path):
    """A two-scenario lineup end to end: one join, two claims, one code,
    both boxes score, one combined board, teardown owns exactly both pools."""
    port = _free_port()
    workshop_port = _free_port()
    _Workshop.server_port = workshop_port
    _Workshop.requests = []
    _Workshop.counter = 0
    _Workshop.fail_claims = 0
    _Workshop.pools = []
    _Workshop.vms = []
    db = tmp_path / "engine.db"
    for sname, boxdir, template, points in (("MBX-A", "mbx-a", 174, 10),
                                            ("MBX-B", "mbx-b", 175, 20)):
        boxes = tmp_path / "boxes" / boxdir
        boxes.mkdir(parents=True)
        (boxes / "scenario.yaml").write_text(
            _mb_scenario_yaml(sname, template, points))
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(db),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_ADMIN_TOKEN": ADMIN,
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_WORKSHOP_URL": f"http://127.0.0.1:{workshop_port}",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "ws-secret",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": "portal-pw",
        "HUITZILOPOCHTLI_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "HUITZILOPOCHTLI_AUTOWARM": "0",
        "PYTHONUNBUFFERED": "1",
    })
    ws = ThreadingHTTPServer(("127.0.0.1", workshop_port), _Workshop)
    threading.Thread(target=ws.serve_forever, daemon=True).start()
    proc = subprocess.Popen([sys.executable, "-m", "engine.server"],
                            cwd=REPO_ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    base = f"http://127.0.0.1:{port}"
    privs, pubs = {}, {}
    try:
        for _ in range(100):
            try:
                if _http("GET", base + "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        auth = {"X-HUITZILOPOCHTLI-Admin-Token": ADMIN}
        status, body = _http("POST", base + "/admin/api/competitions", {
            "slug": "mbx-comp", "name": "MBX Comp",
            "scenarios": [{"name": "MBX-A"}, {"name": "MBX-B"}],
            "max_players": 4, "duration_s": 3600,
        }, auth)
        assert status == 200, body
        comp = json.loads(body)
        assert comp["box_count"] == 2
        status, body = _http("POST",
                             base + f"/admin/api/competitions/{comp['id']}/start",
                             {}, auth)
        assert status in (200, 303), body

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", "/c/mbx-comp/join",
                     body=urllib.parse.urlencode({"name": "Alpha"}),
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 303
        cookie = (resp.getheader("Set-Cookie") or "").split(";", 1)[0]
        conn.close()
        row = _wait_db(db, "SELECT * FROM players WHERE display_name='Alpha'",
                       (), "join_code_plain")
        code, player_id = row["join_code_plain"], row["player_id"]

        deadline = time.time() + 20
        boxes_state = None
        while time.time() < deadline:
            status, body = _http(
                "GET", base + f"/api/public/join/{player_id}/status",
                headers={"Cookie": cookie})
            state = json.loads(body)
            boxes_state = state.get("boxes")
            if boxes_state and all(b.get("claim_url") for b in boxes_state):
                break
            time.sleep(0.2)
        assert boxes_state and len(boxes_state) == 2, boxes_state
        assert {b["scenario_name"] for b in boxes_state} == {"MBX-A", "MBX-B"}
        provs = [r for r in _Workshop.requests
                 if r[0] == "/api/admin/provision"]
        pool_names = {p[2]["pool_name"] for p in provs}
        assert len(pool_names) == 2
        assert all(name.startswith(f"huitz-ranked-{comp['id']}-") for name in pool_names)
        status, fragment = _http("GET", base + "/c/mbx-comp/me?frag=player-boxes",
                                 headers={"Cookie": cookie})
        assert status == 200 and "0 of 2 joined" in fragment
        assert fragment.count("Open VM") == 2 and fragment.count("Copy code") == 1

        for sname, box_id in (("MBX-A", "box-ma"), ("MBX-B", "box-mb")):
            priv, pub = signing.keypair()
            privs[sname], pubs[sname] = priv, pub
            jbody = {"join_code": code, "box_id": box_id,
                     "public_key": base64.b64encode(pub).decode(),
                     "agent_version": AGENT_VERSION, "scenario_name": sname,
                     "scenario_version": 1}
            sig = signing.sign(priv, canon.canonicalize(jbody))
            status, body = _http("POST", base + "/join",
                                 json.dumps(jbody).encode(), {
                                     "Content-Type": "application/json",
                                     "X-HUITZILOPOCHTLI-Sig":
                                         base64.b64encode(sig).decode(),
                                     "X-HUITZILOPOCHTLI-Box": box_id})
            if sname == "MBX-A":
                assert status == 200, body
                page_status, fragment = _http(
                    "GET", base + "/c/mbx-comp/me?frag=player-boxes", headers={"Cookie": cookie})
                assert page_status == 200 and "1 of 2 joined" in fragment
                assert "Copy code" in fragment
                xbody = {"join_code": code, "box_id": "box-x",
                         "public_key": base64.b64encode(pub).decode(),
                         "agent_version": AGENT_VERSION,
                         "scenario_name": "OTHER", "scenario_version": 1}
                xsig = signing.sign(priv, canon.canonicalize(xbody))
                xstat, xbody_r = _http(
                    "POST", base + "/join", json.dumps(xbody).encode(), {
                        "Content-Type": "application/json",
                        "X-HUITZILOPOCHTLI-Sig":
                            base64.b64encode(xsig).decode(),
                        "X-HUITZILOPOCHTLI-Box": "box-x"})
                assert xstat == 409, xbody_r
            assert status == 200, (sname, body)

        for sname, box_id, points in (("MBX-A", "box-ma", 10),
                                      ("MBX-B", "box-mb", 20)):
            ev = [Evidence(check_id="chk-001", check_type="file_regex",
                           host_id="localhost", status=CollectorStatus.OK,
                           raw={"matched": "ok", "present": True},
                           reason="ok", collected_monotonic=0.0,
                           collected_wall_claim=0.0)]
            bundle = Bundle(box_id=box_id, seq=1, boot_id="b",
                            agent_version=AGENT_VERSION, scenario_name=sname,
                            scenario_version=1, evidence=ev,
                            created_wall_claim=0.0,
                            schema_version=SCHEMA_VERSION)
            bsig = signing.sign(privs[sname],
                                canon.canonicalize(dataclasses.asdict(bundle)))
            status, body = _http(
                "POST", base + "/checkin",
                json.dumps(dataclasses.asdict(bundle)).encode(), {
                    "Content-Type": "application/json",
                    "X-HUITZILOPOCHTLI-Sig": base64.b64encode(bsig).decode(),
                    "X-HUITZILOPOCHTLI-Box": box_id})
            assert status == 200, (sname, body)
            assert json.loads(body)["score"]["total"] == points, (sname, body)
        status, body = _http(
            "GET", base + "/api/public/competitions/mbx-comp/leaderboard")
        board = json.loads(body)
        assert board["leaderboard"][0]["total"] == 30, board
        rows = _http("GET", base + "/api/public/competitions/mbx-comp/leaderboard")
        assert '"boxes"' in rows[1], "multi rows carry the per-box breakdown"

        _Workshop.vms = [
            {"vmid": vmid, "pool": pool["code"], "student_id": pool["name"] + "-1",
             "claimed": True, "expired": False}
            for vmid, pool in enumerate(_Workshop.pools, 911)
        ]
        status, body = _http(
            "POST", base + f"/admin/api/competitions/{comp['id']}/end",
            {}, auth)
        assert status in (200, 303), body
        deadline = time.time() + 20
        while time.time() < deadline and _Workshop.pools:
            _http("GET", base + "/health")
            time.sleep(0.5)
        assert _Workshop.pools == [], _Workshop.pools
        deletes = [r for r in _Workshop.requests if r[0].startswith("/api/admin/pools/")]
        assert len(deletes) == 2
    finally:
        proc.terminate()
        ws.shutdown()


def test_team_link_and_roster_http(tmp_path):
    """v1.2 teams over real HTTP: the seat's shareable link, rotation, roster."""
    port = _free_port()
    workshop_port = _free_port()
    _Workshop.server_port = workshop_port
    _Workshop.requests = []
    _Workshop.counter = 0
    _Workshop.fail_claims = 0
    _Workshop.pools = []
    _Workshop.vms = []
    db = tmp_path / "engine.db"
    boxes = tmp_path / "boxes" / "http-comp-box"
    boxes.mkdir(parents=True)
    (boxes / "scenario.yaml").write_text(_scenario_yaml())
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(db),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_ADMIN_TOKEN": ADMIN,
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_WORKSHOP_URL": f"http://127.0.0.1:{workshop_port}",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "ws-secret",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": "portal-pw",
        "HUITZILOPOCHTLI_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "HUITZILOPOCHTLI_AUTOWARM": "0",
        "PYTHONUNBUFFERED": "1",
    })
    ws = ThreadingHTTPServer(("127.0.0.1", workshop_port), _Workshop)
    threading.Thread(target=ws.serve_forever, daemon=True).start()
    proc = subprocess.Popen([sys.executable, "-m", "engine.server"], cwd=REPO_ROOT,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if _http("GET", base + "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        auth = {"X-HUITZILOPOCHTLI-Admin-Token": ADMIN}
        status, body = _http("POST", base + "/admin/api/competitions", {
            "slug": "team-http", "name": "Team HTTP", "scenario_name": "HTTPComp",
            "scenario_version": 1, "max_players": 4, "duration_s": 3600,
            "max_team_members": 2,
        }, auth)
        assert status == 200, body
        comp_id = json.loads(body)["id"]
        status, _body = _http("POST",
                              base + f"/admin/api/competitions/{comp_id}/start",
                              {}, auth)
        assert status in (200, 303)

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", "/c/team-http/join",
                     body=urllib.parse.urlencode({"name": "Ada"}),
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 303
        cookie = (resp.getheader("Set-Cookie") or "").split(";", 1)[0]
        assert cookie.startswith("huitz_player=")
        conn.close()
        player = _wait_db(db, "SELECT * FROM players WHERE display_name='Ada'",
                          (), "team_token_plain")

        status, page = _http(
            "GET", base + f"/c/team-http/team/{player['team_token_plain']}")
        assert status == 200 and "Join the team" in page and 'name="name"' in page

        conn2 = sqlite3.connect(db); conn2.row_factory = sqlite3.Row
        stored = conn2.execute(
            "SELECT value FROM engine_meta WHERE key='server_secret'").fetchone()
        conn2.close()
        from engine.claims import player_csrf
        secret = base64.b64decode(stored["value"])
        csrf = player_csrf(secret, player["player_id"])
        status, _b, hdrs = _http_req(
            port, "POST", f"/c/team-http/team/{player['team_token_plain']}",
            body=urllib.parse.urlencode({"csrf": csrf, "name": "Grace H."}),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        mate_cookie = (hdrs.get("Set-Cookie") or "").split(";", 1)[0]
        assert mate_cookie.startswith("huitz_player=")
        status, page = _http("GET", base + "/", headers={"Cookie": mate_cookie})
        assert status == 200 and "Ada" in page and "Grace H." in page
        assert "/c/team-http/team/" in page

        status, _b, hdrs = _http_req(
            port, "GET", f"/c/team-http/team/{player['team_token_plain']}",
            headers={"Cookie": mate_cookie})
        assert status == 303 and hdrs.get("Location") == "/c/team-http/me"
        status, page = _http(
            "GET", base + f"/c/team-http/team/{player['team_token_plain']}")
        assert status == 200 and "Join the team" in page
        status, _b, hdrs = _http_req(
            port, "POST", f"/c/team-http/team/{player['team_token_plain']}",
            body=urllib.parse.urlencode({"csrf": csrf, "name": "grace h."}),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303

        status, page = _http("GET", base + "/c/team-http/team/nope-nope-nope")
        assert status == 403 and "Team link not valid" in page

        status, _body, _h = _http_req(
            port, "POST", "/c/team-http/team",
            body=urllib.parse.urlencode({"csrf": "forged", "action": "add",
                                         "handle": "Bob"}),
            headers={"Cookie": cookie,
                     "Content-Type": "application/x-www-form-urlencoded"})
        assert status == 403
        status, _body, _h = _http_req(
            port, "POST", "/c/team-http/team",
            body=urllib.parse.urlencode({"csrf": csrf, "action": "add",
                                         "handle": "Bob"}),
            headers={"Cookie": cookie,
                     "Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        status, page = _http("GET", base + "/", headers={"Cookie": cookie})
        assert "Bob" not in page

        status, page, hdrs = _http_req(
            port, "POST", f"/c/team-http/team/{player['team_token_plain']}",
            body=urllib.parse.urlencode({"csrf": csrf, "name": "Carol"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 409 and "roster is full" in page
        assert hdrs.get("Set-Cookie") is None

        status, _body, _h = _http_req(
            port, "POST", "/c/team-http/team",
            body=urllib.parse.urlencode({"csrf": csrf, "action": "remove",
                                         "handle": "grace h."}),
            headers={"Cookie": cookie,
                     "Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        status, _body, _h = _http_req(
            port, "POST", "/c/team-http/team",
            body=urllib.parse.urlencode({"csrf": csrf, "action": "add",
                                         "handle": "Bob"}),
            headers={"Cookie": cookie,
                     "Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        status, _ = _http("GET", base + "/c/team-http/me", headers={"Cookie": mate_cookie})
        assert status == 404
        status, page = _http("GET", base + "/c/team-http/me", headers={"Cookie": cookie})
        assert status == 200 and "Grace H." not in page and "Bob" in page
        status, _, _ = _http_req(port, "GET", console_link(
            player["player_id"], "http://portal.example/r/u1"), headers={"Cookie": mate_cookie})
        assert status == 403

        after_removal = _wait_db(db, "SELECT * FROM players WHERE player_id = ?",
                                 (player["player_id"],), "team_token_plain")
        assert after_removal["team_token_plain"] != player["team_token_plain"]
        status, _, bob_headers = _http_req(
            port, "POST", f"/c/team-http/team/{after_removal['team_token_plain']}",
            body=urllib.parse.urlencode({"csrf": csrf, "name": "Bob"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        bob_cookie = bob_headers["Set-Cookie"].split(";", 1)[0]
        status, _ = _http("GET", base + "/c/team-http/me", headers={"Cookie": bob_cookie})
        assert status == 200

        status, _b, _h = _http_req(
            port, "POST", "/c/team-http/team",
            body=urllib.parse.urlencode({"csrf": csrf, "action": "rotate"}),
            headers={"Cookie": cookie,
                     "Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        status, _ = _http("GET", base + "/c/team-http/me", headers={"Cookie": bob_cookie})
        assert status == 404
        status, page = _http("GET",
                             base + f"/c/team-http/team/{player['team_token_plain']}")
        assert status == 403, "the old team link must stop resolving"
        fresh = _wait_db(db,
                         "SELECT * FROM players WHERE player_id = ?",
                         (player["player_id"],), "team_token_plain")
        assert fresh["team_token_plain"] != player["team_token_plain"]
        status, page = _http(
            "GET", base + f"/c/team-http/team/{fresh['team_token_plain']}")
        assert status == 200 and "Join the team" in page

        status, _b, _h = _http_req(
            port, "POST", "/c/team-http/team",
            body=urllib.parse.urlencode({"csrf": csrf, "action": "remove",
                                         "handle": "Grace H."}),
            headers={"Cookie": cookie,
                     "Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        status, page = _http("GET", base + "/", headers={"Cookie": cookie})
        assert "Grace H." not in page

        now_row = _wait_db(db, "SELECT * FROM players WHERE player_id = ?",
                           (player["player_id"],), "joined_at")
        assert now_row["status"] == "invited"

        status, _b, _h = _http_req(
            port, "POST", "/c/team-http/leave",
            body=urllib.parse.urlencode({"csrf": csrf}),
            headers={"Cookie": cookie,
                     "Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        status, page = _http(
            "GET", base + f"/c/team-http/team/{fresh['team_token_plain']}")
        assert status == 403, "a removed seat's team link must stop resolving"
        conn2 = sqlite3.connect(db); conn2.row_factory = sqlite3.Row
        left = conn2.execute(
            "SELECT status FROM players WHERE player_id = ?",
            (player["player_id"],)).fetchone()
        members = conn2.execute(
            "SELECT COUNT(*) AS n FROM team_members WHERE player_id = ?",
            (player["player_id"],)).fetchone()
        conn2.close()
        assert left["status"] == "removed"
        assert members["n"] == 0
    finally:
        proc.terminate()
        ws.shutdown()


def test_leaderboard_visibility_toggle(tmp_path):
    """The dashboard can conceal the public leaderboard (and reveal it back)."""
    port = _free_port()
    workshop_port = _free_port()
    db = tmp_path / "engine.db"
    boxes = tmp_path / "boxes" / "http-comp-box"
    boxes.mkdir(parents=True)
    (boxes / "scenario.yaml").write_text(_scenario_yaml())
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(db),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_ADMIN_TOKEN": ADMIN,
        "HUITZILOPOCHTLI_ADMIN_PASSWORD": "test-pw",
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_WORKSHOP_URL": f"http://127.0.0.1:{workshop_port}",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "ws-secret",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": "portal-pw",
        "HUITZILOPOCHTLI_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "PYTHONUNBUFFERED": "1",
    })
    ws = ThreadingHTTPServer(("127.0.0.1", workshop_port), _Workshop)
    threading.Thread(target=ws.serve_forever, daemon=True).start()
    proc = subprocess.Popen([sys.executable, "-m", "engine.server"], cwd=REPO_ROOT,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if _http("GET", base + "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        auth = {"X-HUITZILOPOCHTLI-Admin-Token": ADMIN}
        status, body = _http("POST", base + "/admin/api/competitions", {
            "slug": "vis-comp", "name": "Vis Comp", "scenario_name": "HTTPComp",
            "scenario_version": 1, "max_players": 4, "duration_s": 3600,
        }, auth)
        assert status == 200, body
        vis = json.loads(body)
        status, _body = _http("POST",
                              base + f"/admin/api/competitions/{vis['id']}/start",
                              {}, auth)

        status, _body = _http("POST", base + "/c/vis-comp/join",
                              urllib.parse.urlencode({"name": "Ada"}),
                              {"Content-Type": "application/x-www-form-urlencoded"})
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        player = conn.execute(
            "SELECT * FROM players WHERE display_name='Ada'").fetchone()
        conn.close()
        assert player is not None
        code = player["join_code_plain"]
        priv, pub = signing.keypair()
        join_body = {
            "join_code": code, "box_id": "box-vis-1",
            "public_key": base64.b64encode(pub).decode(),
            "agent_version": AGENT_VERSION, "scenario_name": "HTTPComp",
            "scenario_version": 1,
        }
        sig = signing.sign(priv, canon.canonicalize(join_body))
        status, body = _http("POST", base + "/join", json.dumps(join_body).encode(), {
            "Content-Type": "application/json",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(sig).decode(),
            "X-HUITZILOPOCHTLI-Box": "box-vis-1",
        })
        assert status == 200, body
        ev = [Evidence(check_id="banner", check_type="file_regex",
                       host_id="localhost", status=CollectorStatus.OK,
                       raw={"matched": "ok", "present": True}, reason="ok",
                       collected_monotonic=0.0, collected_wall_claim=0.0)]
        bundle = Bundle(box_id="box-vis-1", seq=1, boot_id="b",
                        agent_version=AGENT_VERSION, scenario_name="HTTPComp",
                        scenario_version=1, evidence=ev,
                        created_wall_claim=0.0, schema_version=SCHEMA_VERSION)
        bsig = signing.sign(priv, canon.canonicalize(dataclasses.asdict(bundle)))
        status, _body = _http("POST", base + "/checkin",
                              json.dumps(dataclasses.asdict(bundle)).encode(), {
            "Content-Type": "application/json",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(bsig).decode(),
            "X-HUITZILOPOCHTLI-Box": "box-vis-1",
        })
        assert status == 200, body

        status, page = _http("GET", base + "/c/vis-comp")
        assert status == 200 and "Ada" in page
        status, body = _http("GET", base + "/api/public/competitions/vis-comp/leaderboard")
        assert json.loads(body)["leaderboard"][0]["name"] == "Ada"

        from tests.helpers import login_session
        dash_cookie = login_session(_http_req, port,
                                    username="admin", password="test-pw")

        status, reason = _http("POST",
                               base + f"/admin/api/competitions/{vis['id']}/leaderboard-visibility",
                               {"hidden": 1}, auth)
        assert status in (200, 303), reason
        status, page = _http("GET", base + "/c/vis-comp")
        assert "Standings are hidden by the organizers." in page
        assert "Ada" not in page
        status, page = _http("GET", base + "/c/vis-comp/display")
        assert "Standings are hidden by the organizers." in page
        status, body = _http("GET", base + "/api/public/competitions/vis-comp/leaderboard")
        assert json.loads(body)["leaderboard"] == []

        status, page = _http("GET", base + "/admin",
                             headers={"Cookie": dash_cookie})
        assert "Show leaderboard" in page

        status, body = _http("POST",
                             base + f"/admin/api/competitions/{vis['id']}/leaderboard-visibility",
                             {"hidden": 0}, auth)
        assert status in (200, 303), body
        status, page = _http("GET", base + "/c/vis-comp")
        assert "Ada" in page
        status, body = _http("GET", base + "/api/public/competitions/vis-comp/leaderboard")
        assert json.loads(body)["leaderboard"][0]["name"] == "Ada"

        status, page = _http("GET", base + "/")
        assert status == 200
        assert 'id="home"' in page and 'data-live="score"' in page
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        ws.shutdown()


def test_extend_overtime(tmp_path):
    """Admin overtime: running clocks slide, expiry-finished runs resume."""
    port = _free_port()
    workshop_port = _free_port()
    db = tmp_path / "engine.db"
    boxes = tmp_path / "boxes" / "ot-comp-box"
    boxes.mkdir(parents=True)
    (boxes / "scenario.yaml").write_text(_scenario_yaml())
    _Workshop.requests = []
    _Workshop.pools = []
    _Workshop.vms = []
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(db),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_ADMIN_TOKEN": ADMIN,
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_WORKSHOP_URL": f"http://127.0.0.1:{workshop_port}",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "ws-secret",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": "portal-pw",
        "HUITZILOPOCHTLI_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "PYTHONUNBUFFERED": "1",
    })
    ws = ThreadingHTTPServer(("127.0.0.1", workshop_port), _Workshop)
    threading.Thread(target=ws.serve_forever, daemon=True).start()
    proc = subprocess.Popen([sys.executable, "-m", "engine.server"], cwd=REPO_ROOT,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    base = f"http://127.0.0.1:{port}"
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    try:
        for _ in range(100):
            try:
                if _http("GET", base + "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        auth = {"X-HUITZILOPOCHTLI-Admin-Token": ADMIN}
        status, body = _http("POST", base + "/admin/api/competitions", {
            "slug": "ot-comp", "name": "OT Comp", "scenario_name": "HTTPComp",
            "scenario_version": 1, "max_players": 4, "duration_s": 3600,
        }, auth)
        assert status == 200, body
        ot = json.loads(body)
        status, body = _http("POST",
                             base + f"/admin/api/competitions/{ot['id']}/start",
                             {}, auth)
        assert status in (200, 303), body

        status, _page, headers = _http_req(
            port, "POST", "/c/ot-comp/join", urllib.parse.urlencode({"name": "Ada"}), form)
        assert status == 303 and headers["Location"] == "/c/ot-comp/me"
        player = _wait_db(db, "SELECT * FROM players WHERE display_name=?",
                          ("Ada",), "claim_expires_at")
        priv, pub = signing.keypair()
        join_body = {
            "join_code": player["join_code_plain"], "box_id": "box-ot-1",
            "public_key": base64.b64encode(pub).decode(),
            "agent_version": AGENT_VERSION, "scenario_name": "HTTPComp",
            "scenario_version": 1,
        }
        sig = signing.sign(priv, canon.canonicalize(join_body))
        status, body = _http("POST", base + "/join", json.dumps(join_body).encode(), {
            "Content-Type": "application/json",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(sig).decode(),
            "X-HUITZILOPOCHTLI-Box": "box-ot-1",
        })
        assert status == 200, body
        conn = sqlite3.connect(db); conn.row_factory = sqlite3.Row
        player = conn.execute(
            "SELECT * FROM players WHERE display_name='Ada'").fetchone()
        conn.close()
        bound_ends = player["ends_at"]

        status, body = _http(
            "POST", base + f"/admin/api/competitions/{ot['id']}/extend",
            urllib.parse.urlencode({"minutes": "15"}), auth)
        assert status == 200, body
        report = json.loads(body)
        assert report["ok"] is True and len(report["extended"]) == 1
        assert report["extended"][0]["player_id"] == player["player_id"]
        assert report["vm_bump"] == {
            "bumped": False, "reason": "portal reclaim clocks have headroom"}
        conn = sqlite3.connect(db); conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM players WHERE player_id = ?",
                           (player["player_id"],)).fetchone()
        conn.close()
        assert row["ends_at"] == bound_ends + 900
        status, body = _http(
            "GET", base + "/api/public/competitions/ot-comp/leaderboard")
        lead = json.loads(body)["leaderboard"][0]
        assert 900 < lead["remaining_s"] <= 4500

        _Workshop.vms = [{"vmid": 352, "student_id": _Workshop.pools[0]["name"] + "-1",
                          "pool": "PROV1", "claimed": True, "expired": False,
                          "os": "Linux", "expires_at": row["ends_at"] - 300}]
        conn = sqlite3.connect(db)
        conn.execute("UPDATE players SET claim_expires_at = ? WHERE player_id = ?",
                     (row["ends_at"] - 300, player["player_id"]))
        conn.commit(); conn.close()
        _n_before = len([r for r in _Workshop.requests
                         if r[0] == "/api/admin/extend"])
        status, body = _http(
            "POST", base + f"/admin/api/competitions/{ot['id']}/extend",
            urllib.parse.urlencode({"minutes": "10"}), auth)
        assert status == 200, body
        report = json.loads(body)
        # Sized to the deadline it has to clear, not to the 10 minutes of
        # overtime alone: this claim clock already ended 5 minutes short of a
        # run that now has more than an hour to go, and a flat one-hour bump
        # would leave the bound box expiring mid-run again.
        extends = [r[2] for r in _Workshop.requests[_n_before:]
                   if r[0] == "/api/admin/extend"]
        assert {e["vmid"] for e in extends} == {352}, extends
        deadline_s = row["ends_at"] + 600 - time.time()
        assert any(deadline_s < e["hours"] * 3600 <= deadline_s + 3900
                   for e in extends), extends
        assert report["vm_bump"]["bumped"] is True
        assert report["vm_bump"]["outcomes"] == [{"vmid": 352, "ok": True}]

        conn = sqlite3.connect(db)
        conn.execute("UPDATE players SET ends_at = ? WHERE player_id = ?",
                     (time.time() - 60, player["player_id"]))
        conn.commit(); conn.close()
        ev = [Evidence(check_id="banner", check_type="file_regex",
                       host_id="localhost", status=CollectorStatus.OK,
                       raw={"matched": "ok", "present": True}, reason="ok",
                       collected_monotonic=0.0, collected_wall_claim=0.0)]
        bundle = Bundle(box_id="box-ot-1", seq=2, boot_id="b",
                        agent_version=AGENT_VERSION, scenario_name="HTTPComp",
                        scenario_version=1, evidence=ev,
                        created_wall_claim=0.0, schema_version=SCHEMA_VERSION)
        bsig = signing.sign(priv, canon.canonicalize(dataclasses.asdict(bundle)))
        status, _body = _http("POST", base + "/checkin",
                              json.dumps(dataclasses.asdict(bundle)).encode(), {
            "Content-Type": "application/json",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(bsig).decode(),
            "X-HUITZILOPOCHTLI-Box": "box-ot-1",
        })
        assert status == 200
        conn = sqlite3.connect(db); conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM players WHERE player_id = ?",
                           (player["player_id"],)).fetchone()
        conn.close()
        assert row["status"] == "finished"
        status, body = _http(
            "POST", base + f"/admin/api/competitions/{ot['id']}/extend",
            urllib.parse.urlencode({"minutes": "10"}), auth)
        assert status == 200, body
        report = json.loads(body)
        assert [r["name"] for r in report["resumed"]] == ["Ada"]
        seq3 = dataclasses.replace(bundle, seq=3)
        bsig = signing.sign(priv, canon.canonicalize(dataclasses.asdict(seq3)))
        status, _body = _http("POST", base + "/checkin",
                              json.dumps(dataclasses.asdict(seq3)).encode(), {
            "Content-Type": "application/json",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(bsig).decode(),
            "X-HUITZILOPOCHTLI-Box": "box-ot-1",
        })
        assert status == 200
        conn = sqlite3.connect(db)
        st = conn.execute("SELECT status FROM players WHERE player_id = ?",
                          (player["player_id"],)).fetchone()[0]
        conn.close()
        assert st == "running"

        status, body = _http(
            "POST", base + f"/admin/api/competitions/{ot['id']}/extend",
            urllib.parse.urlencode({"minutes": "0"}), auth)
        assert status == 400 and "between 1 minute" in body
        status, _body = _http("POST",
                              base + f"/admin/api/competitions/{ot['id']}/end",
                              {}, auth)
        assert status in (200, 303)
        status, body = _http(
            "POST", base + f"/admin/api/competitions/{ot['id']}/extend",
            urllib.parse.urlencode({"minutes": "15"}), auth)
        assert status == 409 and "not live" in body
    finally:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        ws.shutdown()


def test_admin_api_build_reports_deployment_identity(tmp_path):
    """The admin build endpoint reports the deployment's build_info.json."""
    port = _free_port()
    workshop_port = _free_port()
    db = tmp_path / "engine.db"
    boxes = tmp_path / "boxes" / "ot-comp-box"
    boxes.mkdir(parents=True)
    (boxes / "scenario.yaml").write_text(_scenario_yaml())
    _Workshop.requests = []
    _Workshop.pools = []
    _Workshop.vms = []
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(db),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_ADMIN_TOKEN": ADMIN,
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_WORKSHOP_URL": f"http://127.0.0.1:{workshop_port}",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "ws-secret",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": "portal-pw",
        "HUITZILOPOCHTLI_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "PYTHONUNBUFFERED": "1",
    })
    ws = ThreadingHTTPServer(("127.0.0.1", workshop_port), _Workshop)
    threading.Thread(target=ws.serve_forever, daemon=True).start()
    proc = subprocess.Popen([sys.executable, "-m", "engine.server"], cwd=REPO_ROOT,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    base = f"http://127.0.0.1:{port}"
    started = time.time()
    try:
        for _ in range(100):
            try:
                if _http("GET", base + "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        status, body = _http("GET", base + "/admin/api/build")
        assert status == 403, body
        status, body = _http("GET", base + "/admin/api/build",
                             headers={"X-HUITZILOPOCHTLI-Admin-Token": ADMIN})
        assert status == 200, body
        info = json.loads(body)
        assert info["commit"] is None
        assert info["built_at"] is None
        assert started - 5 <= info["started_at"] <= time.time()
    finally:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        ws.shutdown()
