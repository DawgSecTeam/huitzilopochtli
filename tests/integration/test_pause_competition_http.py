"""Admin pause/resume over real HTTP with the fake workshop portal.

The engine freeze and the portal cut are unit-tested separately; this proves the
one admin action drives both sides and that the paused state is visible.
"""
import json
import sqlite3

from tests.integration.test_admin_action_guards import ADMIN, _engine
from tests.integration.test_competition_http import _Workshop, _http

AUTH = {"X-HUITZILOPOCHTLI-Admin-Token": ADMIN}


def test_pause_resume_drives_the_portal_cut(tmp_path):
    proc, base, db = _engine(tmp_path)
    try:
        status, body = _http("POST", base + "/admin/api/competitions", {
            "slug": "pause-comp", "name": "Pause Comp",
            "scenario_name": "HTTPComp", "scenario_version": 1,
            "max_players": 4, "duration_s": 3600}, AUTH)
        assert status == 200, body
        comp_id = json.loads(body)["id"]
        _http("POST", base + f"/admin/api/competitions/{comp_id}/start", {}, AUTH)

        # Pretend the first claim already pinned a portal pool; that is the
        # path that makes the engine call the portal cut endpoints.
        conn = sqlite3.connect(db)
        conn.execute("UPDATE competitions SET workshop_pool_code='PROV1' "
                     "WHERE id=?", (comp_id,))
        conn.commit()
        conn.close()

        status, body = _http("GET", base + "/api/public/competitions/pause-comp")
        assert json.loads(body)["paused"] is False

        status, body = _http("POST", base + f"/admin/api/competitions/{comp_id}/pause",
                             {}, AUTH)
        assert status == 200, body
        state = json.loads(body)
        assert state["ok"] is True and state["state"] == "paused", state
        assert any(r[0] == "/api/admin/pools/PROV1/pause"
                   for r in _Workshop.requests), _Workshop.requests
        conn = sqlite3.connect(db)
        row = conn.execute("SELECT paused_at, pause_state FROM competitions "
                           "WHERE id=?", (comp_id,)).fetchone()
        conn.close()
        assert row[0] and row[1] == "paused"

        status, body = _http("GET", base + "/api/public/competitions/pause-comp")
        assert json.loads(body)["paused"] is True
        status, page = _http("GET", base + "/c/pause-comp")
        assert status == 200 and "Competition paused" in page, page[:500]
        # A scheduled end cannot be set while paused (it would be double-shifted).
        status, body = _http(
            "POST", base + f"/admin/api/competitions/{comp_id}/schedule-end",
            {"ends_at": "2030-01-01T00:00:00"}, AUTH)
        assert status == 409, body
        status, body = _http("POST", base + f"/admin/api/competitions/{comp_id}/pause",
                             {}, AUTH)
        assert status == 409, body

        status, body = _http("POST", base + f"/admin/api/competitions/{comp_id}/resume",
                             {}, AUTH)
        assert status == 200, body
        resumed = json.loads(body)
        assert resumed["ok"] is True and resumed["state"] == "none", resumed
        assert any(r[0] == "/api/admin/pools/PROV1/resume"
                   for r in _Workshop.requests), _Workshop.requests
        conn = sqlite3.connect(db)
        row = conn.execute("SELECT paused_at, pause_state, pause_total_s "
                           "FROM competitions WHERE id=?", (comp_id,)).fetchone()
        conn.close()
        assert row[0] is None and row[1] == "none"
        assert row[2] is not None and row[2] >= 0
        # Resume is not repeatable once the freeze is gone.
        status, body = _http("POST", base + f"/admin/api/competitions/{comp_id}/resume",
                             {}, AUTH)
        assert status == 409, body
    finally:
        proc.terminate()
        proc.wait(timeout=10)
