"""Reloading the engine over a live field.

Restarts the actual engine *process* (SIGTERM, the way systemd's stop and
restart send it) while a ranked competition is live against a fake workshop
portal, and checks the two halves of the promise:

* **nothing destroyed** — a stop is not an End: no clone is destroyed, no pool
  deleted, no claim released. Teardown is an explicit operator action and
  per-competition state never lives in the process, so a reload cannot reach a
  running box.
* **nothing dropped** — work that was in the air lands: an in-flight portal
  claim finishes and is recorded, and the new process resumes the live runs
  instead of idling until its next tick.

The portal is the fake from ``test_multi_competition``; ``claim_entered`` lets a
test park a claim inside the portal call so a stop can be made to interrupt it.
"""
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import ThreadingHTTPServer

import pytest

from test_multi_competition import (ADMIN, PORTAL_PW, _Portal, _free_port,
                                    _http, _scenario_yaml)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class _ReloadPortal(_Portal):
    """The multi-competition fake, with a knob that parks ``/api/claim`` inside
    the portal so a stop can be timed against a call that has not landed."""

    claim_entered = threading.Event()
    claim_delay = 0.0

    def do_POST(self):
        if self.path == "/api/claim" and type(self).claim_delay:
            type(self).claim_entered.set()
            time.sleep(type(self).claim_delay)
        super().do_POST()


def _reset_portal():
    _ReloadPortal.pools = []
    _ReloadPortal.vms = []
    _ReloadPortal.destroyed = []
    _ReloadPortal.counter = 0
    _ReloadPortal.claim_entered = threading.Event()
    _ReloadPortal.claim_delay = 0.0


def _rows(db, sql, args=()):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, args)]
    finally:
        conn.close()


def _audit(db, action):
    return [json.loads(r["details_json"] or "{}") for r in _rows(
        db, "SELECT details_json FROM audit_log WHERE action = ? ORDER BY id",
        (action,))]


class _Engine:
    """One engine process over one database. ``stop()``/``start()`` are the two
    halves of a reload; the port and the file never change."""

    def __init__(self, tmp_path, env, port, portal_port):
        self.env = env
        self.port = port
        self.db = env["HUITZILOPOCHTLI_DB_PATH"]
        self.base = f"http://127.0.0.1:{port}"
        self.auth = {"X-HUITZILOPOCHTLI-Admin-Token": ADMIN}
        self.portal = ThreadingHTTPServer(("127.0.0.1", portal_port),
                                          _ReloadPortal)
        threading.Thread(target=self.portal.serve_forever, daemon=True).start()
        self.proc = None
        self.health = {}
        self.start()

    # -- process ----------------------------------------------------------

    def start(self, timeout=30.0):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "engine.server"], cwd=REPO_ROOT,
            env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                status, body = _http("GET", self.base + "/health")
                if status == 200:
                    self.health = json.loads(body)
                    return self.health
            except Exception:  # noqa: BLE001 — polling a port that may not bind
                pass
            if self.proc.poll() is not None:
                raise RuntimeError(self.log()[-3000:])
            time.sleep(0.1)
        raise TimeoutError(f"engine never became healthy: {self.log()[-3000:]}")

    def stop(self, timeout=30.0):
        """SIGTERM and wait for the exit: returns (code, seconds taken)."""
        if self.proc.poll() is not None:
            raise RuntimeError("engine process was already gone")
        before = self.health.get("started_at") or 0.0
        started = time.monotonic()
        self.proc.terminate()
        code = self.proc.wait(timeout=timeout)
        return code, time.monotonic() - started, before

    def restart(self):
        code, took, before = self.stop()
        after = self.start()
        return {"exit": code, "seconds": took, "before": before, "after": after}

    def log(self):
        try:
            return self.proc.stdout.read()[-4000:] if self.proc.stdout else ""
        except Exception:  # noqa: BLE001
            return ""

    def kill(self):
        try:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=5)
        finally:
            self.portal.shutdown()
            self.portal.server_close()

    # -- surface ----------------------------------------------------------

    def create(self, slug, name):
        status, raw = _http("POST", self.base + "/admin/api/competitions", {
            "slug": slug, "name": name, "scenario_name": "MultiComp",
            "scenario_version": 1, "max_players": 8, "duration_s": 3600,
        }, self.auth)
        assert status == 200, raw
        comp = json.loads(raw)
        status, raw = _http(
            "POST", f"{self.base}/admin/api/competitions/{comp['id']}/start",
            {}, self.auth)
        assert status in (200, 303), raw
        return comp

    def join(self, slug, name):
        """Post the join form, keeping the player cookie as a browser would."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request("POST", f"/c/{slug}/join",
                         body=urllib.parse.urlencode({"name": name}),
                         headers={"Content-Type":
                                  "application/x-www-form-urlencoded"})
            resp = conn.getresponse()
            resp.read()
            cookie = resp.getheader("Set-Cookie")
            return resp.status, (cookie.split(";", 1)[0] if cookie else None)
        finally:
            conn.close()

    def get_as(self, path, cookie):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request("GET", path, headers={"Cookie": cookie or ""})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
            return resp.status, body
        finally:
            conn.close()

    def wait_for(self, predicate, timeout=30.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.2)
        return False


def _env(tmp_path, port, portal_port, sweep_interval):
    box = tmp_path / "boxes" / "multi-comp"
    box.mkdir(parents=True, exist_ok=True)
    (box / "scenario.yaml").write_text(_scenario_yaml())
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(tmp_path / "engine.db"),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_ADMIN_TOKEN": ADMIN,
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_WORKSHOP_URL": f"http://127.0.0.1:{portal_port}",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "ws-secret",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": PORTAL_PW,
        "HUITZILOPOCHTLI_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "HUITZILOPOCHTLI_SWEEP_INTERVAL_S": sweep_interval,
        "PYTHONUNBUFFERED": "1",
    })
    env.pop("HUITZILOPOCHTLI_ENGINE_RECORD_PATH", None)
    return env


@pytest.fixture
def field(tmp_path):
    _reset_portal()
    live = {}

    def make(sweep_interval="5"):
        port, portal_port = _free_port(), _free_port()
        engine = _Engine(tmp_path,
                         _env(tmp_path, port, portal_port, sweep_interval),
                         port, portal_port)
        live["engine"] = engine
        return engine

    yield make
    if "engine" in live:
        live["engine"].kill()


def test_restart_over_a_live_competition_destroys_and_loses_nothing(field):
    engine = field()
    db = engine.db
    engine.create("reload", "Reload Field")
    status, cookie = engine.join("reload", "Ada")
    assert status == 303, status
    assert engine.wait_for(lambda: _rows(
        db, "SELECT claim_uid FROM players WHERE claim_uid IS NOT NULL")), \
        f"the box was never handed out: {engine.log()}"

    player_sql = ("SELECT player_id, display_name, status, claim_uid, ends_at, "
                  "join_code_expires_at FROM players")
    comp_sql = ("SELECT id, slug, status, workshop_pool_code, "
                "workshop_pool_name, started_at, duration_s FROM competitions")
    players, comps = _rows(db, player_sql), _rows(db, comp_sql)
    assert players[0]["claim_uid"] and comps[0]["status"] == "live"
    pools_before = [p["code"] for p in _ReloadPortal.pools]
    assert pools_before and _ReloadPortal.destroyed == []

    outcome = engine.restart()
    # A clean exit rather than a death by signal: the drain ran.
    assert outcome["exit"] == 0, outcome
    assert outcome["after"]["started_at"] > outcome["before"], outcome
    assert outcome["after"]["live"] == 1
    assert outcome["after"]["graceful_stop"] is True

    # Stopping is not Ending: the portal was never asked to destroy anything,
    # and the seat kept the box it was given.
    assert _ReloadPortal.destroyed == [], _ReloadPortal.destroyed
    assert [p["code"] for p in _ReloadPortal.pools] == pools_before
    assert _rows(db, player_sql) == players
    assert _rows(db, comp_sql) == comps

    # The player's own session still works: signed with a secret from the
    # database, not from the process that issued it.
    status, body = engine.get_as("/c/reload/me", cookie)
    assert status == 200, body[:400]
    assert "Ada" in body

    stops = _audit(db, "engine_stop")
    assert stops and stops[-1]["drained"] is True and stops[-1]["live"] == 1
    assert _audit(db, "engine_start")[-1]["live_competitions"] == ["reload"]

    # And the reloaded engine still runs the field: a second seat joins into
    # the same pool and gets its own box.
    status, _cookie = engine.join("reload", "Bo")
    assert status == 303
    assert engine.wait_for(lambda: len(_rows(
        db, "SELECT claim_uid FROM players WHERE claim_uid IS NOT NULL")) == 2), \
        engine.log()


def test_a_claim_in_the_air_lands_rather_than_being_cut(field):
    # The join page answers the browser and keeps claiming in a detached thread,
    # so the request is long finished by the time the portal answers. An abrupt
    # stop used to lose the box the portal had just handed over — and with the
    # sweep interval set to ten minutes here, nothing else could have covered it.
    engine = field(sweep_interval="600")
    db = engine.db
    _ReloadPortal.claim_delay = 3.0
    try:
        engine.create("midair", "Mid-Air Claim")
        status, _cookie = engine.join("midair", "Ada")
        assert status == 303
        assert _ReloadPortal.claim_entered.wait(15), "claim never reached portal"
        code, took, _before = engine.stop()
        assert code == 0, code
        assert took >= 2.0, (
            f"the engine exited after {took:.1f}s, cutting the portal call it "
            "had started")
        uid = _rows(db, "SELECT claim_uid FROM players")[0]["claim_uid"]
        assert uid, f"the portal handed out a box the engine never recorded: {engine.log()}"
        claims = [p for p in _ReloadPortal.vms]
        stops = _audit(db, "engine_stop")
        assert stops[-1]["drained"] is True, stops[-1]
    finally:
        _ReloadPortal.claim_delay = 0.0


def test_the_reload_resumes_live_work_without_waiting_for_a_tick(field):
    # The sweep loop used to sleep before its first tick, so a reload left every
    # live competition stalled for a whole interval. The interval here is ten
    # minutes: only a first tick that runs immediately can end this run.
    engine = field(sweep_interval="600")
    comp = engine.create("due", "Due To End")
    db = engine.db
    assert engine.stop()[0] == 0
    assert _rows(db, "SELECT status FROM competitions")[0]["status"] == "live"

    conn = sqlite3.connect(db)
    try:
        conn.execute("UPDATE competitions SET scheduled_end_at = ? WHERE id = ?",
                     (time.time() - 1.0, comp["id"]))
        conn.commit()
    finally:
        conn.close()

    engine.start()
    assert engine.wait_for(lambda: _rows(
        db, "SELECT status FROM competitions")[0]["status"] == "ended", 30), (
        "the sweep did not run until its next tick, so a reload stalls "
        "scheduled ends, claim retries and releases for the whole interval")


def test_health_advertises_the_build_and_the_drain(field):
    engine = field()
    health = engine.health
    assert health["ok"] is True and health["graceful_stop"] is True
    assert isinstance(health["started_at"], float) and health["started_at"] > 0
    assert "commit" in health
    assert engine.stop()[0] == 0


def test_install_script_restarts_an_active_unit():
    # `systemctl enable --now` is a no-op on a unit that is already running,
    # which is how a code copy used to leave the OLD process serving the NEW
    # tree. The deploy must restart explicitly and then prove a newer process
    # is answering.
    script = os.path.join(REPO_ROOT, "engine", "deploy", "install.sh")
    with open(script, encoding="utf-8") as fh:
        text = fh.read()
    assert 'systemctl restart "$UNIT"' in text
    assert "health_is_newer_than" in text
    assert "HUITZ_DEPLOY_FORCE" not in text
