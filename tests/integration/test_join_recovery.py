"""Player join stays responsive during provisioning and recovery verifies the seat."""
import base64
import http.client
import json
import re
import sqlite3
import time
import urllib.parse

from common import canon
from common.crypto import signing
from common.version import AGENT_VERSION
from tests.integration.test_admin_action_guards import _engine
from tests.integration.test_competition_http import (
    ADMIN, _Workshop, _http, _wait_claim_url, _wait_db)

SLUG = "rec-comp"


def _setup(tmp_path):
    proc, base, db = _engine(tmp_path)
    return proc, base, db, {"X-HUITZILOPOCHTLI-Admin-Token": ADMIN}


def _create_and_start(base, auth):
    status, body = _http("POST", base + "/admin/api/competitions", {
        "slug": SLUG, "name": "Rec Comp", "scenario_name": "HTTPComp",
        "scenario_version": 1, "max_players": 4, "duration_s": 3600,
    }, auth)
    assert status == 200, body
    comp = json.loads(body)
    status, body = _http(
        "POST", base + f"/admin/api/competitions/{comp['id']}/start", {}, auth)
    assert status in (200, 303), body
    return comp


def _port(base):
    return int(base.rsplit(":", 1)[1])


def _join(port, name):
    """Join without using the resulting cookie (a browser that drops it)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("POST", f"/c/{SLUG}/join",
                 body=urllib.parse.urlencode({"name": name}),
                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    resp = conn.getresponse()
    resp.read()
    cookie = (resp.getheader("Set-Cookie") or "").split(";", 1)[0]
    conn.close()
    return resp, cookie


def _post_form(port, path, fields, cookie=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie:
        headers["Cookie"] = cookie
    conn.request("POST", path, body=urllib.parse.urlencode(fields),
                 headers=headers)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    headers_out = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, body, headers_out


def _player_row(db, name):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT * FROM players WHERE display_name=?", (name,)).fetchone()
    conn.close()
    return row


def test_join_seats_the_cookie_before_provisioning(tmp_path, monkeypatch):
    """A slow pool must not hold the join response (and its cookie) hostage."""
    monkeypatch.setenv("HUITZILOPOCHTLI_SWEEP_INTERVAL_S", "5")
    proc, base, db, auth = _setup(tmp_path)
    try:
        _create_and_start(base, auth)
        port = _port(base)

        _Workshop.claim_delay = 3.0
        _Workshop.defer_claims = True
        t0 = time.time()
        resp, cookie = _join(port, "Slow")
        took = time.time() - t0
        assert resp.status == 303, resp.status
        assert resp.getheader("Location") == f"/c/{SLUG}/me"
        assert cookie.startswith("huitz_player="), cookie
        # The fake portal's claim sleeps 3 s; the join POST must be well
        # ahead of it (pool provision answers fast; only the claim waits).
        assert took < 2.0, f"join POST waited for provisioning ({took:.2f}s)"

        status, page = _http("GET", f"{base}/c/{SLUG}")
        assert status == 200 and "1 waiting for a VM" in page, page[:400]
        status, body = _http(
            "GET", f"{base}/api/public/competitions/{SLUG}")
        assert json.loads(body)["waiting_count"] == 1

        run_url = f"{base}/c/{SLUG}/me"
        status, page = _http("GET", run_url, headers={"Cookie": cookie})
        assert status == 200 and "Preparing your VM" in page
        fragment_url = run_url + "?frag=player-boxes"
        status, _ = _http("GET", fragment_url)
        assert status == 404
        status, fragment = _http("GET", fragment_url, headers={"Cookie": cookie})
        assert status == 200 and fragment.startswith('<div id="player-boxes"')
        assert "Preparing your VM" in fragment and "<html" not in fragment

        _Workshop.claim_delay = 0.0
        row = _wait_db(db, "SELECT * FROM players WHERE display_name=?", ("Slow",), "claim_url")
        status, fragment = _http("GET", fragment_url, headers={"Cookie": cookie})
        assert status == 200 and "Open my VM" in fragment
        assert f'/api/public/join/{row["player_id"]}/open?' in fragment
        assert "http://portal.example/r/u1" not in fragment and "<html" not in fragment
    finally:
        _Workshop.claim_delay = 0.0
        _Workshop.defer_claims = False
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def test_seat_recovery_relinks_a_lost_browser(tmp_path):
    """The 409 offers recovery, and the recover form re-binds the browser."""
    proc, base, db, auth = _setup(tmp_path)
    try:
        _create_and_start(base, auth)
        port = _port(base)
        resp, lost = _join(port, "Ada")
        assert resp.status == 303
        run_url = f"{base}/c/{SLUG}/me"
        status, dashboard = _http("GET", run_url, headers={"Cookie": lost})
        assert status == 200
        recovery_code = re.search(r"Seat recovery code <code>([^<]+)</code>", dashboard)[1]
        row = _player_row(db, "Ada")
        assert row is not None
        _wait_claim_url(base, row["player_id"],
                        "http://portal.example/r/u1",
                        headers=auth)

        status, page, _ = _post_form(port, f"/c/{SLUG}/join", {"name": "Ada"})
        assert status == 409, page[:300]
        assert "already reserved in Rec Comp" in page
        assert 'name="recovery_code"' in page
        assert f'action="/c/{SLUG}/recover"' in page
        assert 'value="Ada"' in page

        status, _body, headers = _post_form(
            port, f"/c/{SLUG}/recover", {"name": "Ada", "recovery_code": recovery_code})
        assert status == 303, _body[:300]
        assert headers.get("location") == f"/c/{SLUG}/me"
        cookie = (headers.get("set-cookie") or "").split(";", 1)[0]
        assert cookie.startswith("huitz_player=") and cookie != lost
        status, _ = _http("GET", run_url, headers={"Cookie": lost})
        assert status == 404
        status, page = _http("GET", run_url, headers={"Cookie": cookie})
        assert status == 200 and "You're in Rec Comp" in page
        assert "Open my VM" in page

        conn = sqlite3.connect(db)
        n = conn.execute("SELECT COUNT(*) FROM players").fetchone()[0]
        audit = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='seat_recover'"
        ).fetchone()[0]
        conn.close()
        assert n == 1 and audit == 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def test_seat_recovery_requires_more_than_the_display_name(tmp_path):
    proc, base, db, auth = _setup(tmp_path)
    try:
        _create_and_start(base, auth)
        port = _port(base)
        resp, _lost = _join(port, "Bob")
        assert resp.status == 303
        row = _wait_db(db, "SELECT * FROM players WHERE display_name=?",
                       ("Bob",), "claim_uid")
        code = row["join_code_plain"]

        priv, pub = signing.keypair()
        join_body = {
            "join_code": code, "box_id": "box-rec-1",
            "public_key": base64.b64encode(pub).decode(),
            "agent_version": AGENT_VERSION, "scenario_name": "HTTPComp",
            "scenario_version": 1,
        }
        sig = signing.sign(priv, canon.canonicalize(join_body))
        status, body = _http("POST", base + "/join", json.dumps(join_body).encode(), {
            "Content-Type": "application/json",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(sig).decode(),
            "X-HUITZILOPOCHTLI-Box": "box-rec-1",
        })
        assert status == 200, body

        status, page, _ = _post_form(port, f"/c/{SLUG}/join", {"name": "Bob"})
        assert status == 409 and "already reserved in Rec Comp" in page
        assert 'name="recovery_code"' in page

        status, _body, headers = _post_form(
            port, f"/c/{SLUG}/recover", {"name": "Bob"})
        assert status == 403
        assert headers.get("set-cookie") is None

        status, _body, headers = _post_form(
            port, f"/c/{SLUG}/recover", {"name": "Nobody"})
        assert status == 403
        assert headers.get("set-cookie") is None
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
