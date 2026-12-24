"""Regressions for wave-3 engine fix W2L-3: teammate sessions must not see
captain-only team controls, and /api/public/me must surface the handle a
teammate session holds (it previously returned only the captain's identity).

Covers: read-only team panel for member sessions (engine/web/public.py
_team_inner, engine/web/player.py home_competition_page), the is_captain /
member_handle context (engine/routes/public.py _team_context), and the
/api/public/me payload (engine/routes/public.py _handle_public_me).
"""
import time

import pytest

from common.schema import SCHEMA_VERSION
from engine import claims, competition
from engine import scenario as scenario_mod
from engine import web
from engine.routes import public as public_routes
from engine.store import Store
from engine.store import CompetitionRecord, PlayerRecord


# --- pure web-layer fixtures (mirror tests/unit/test_web_pages.py) ----------

def _comp(**over):
    now = time.time()
    base = dict(id="c1", slug="demo", name="Demo Cup", scenario_name="demo",
                scenario_version=1, status="live", join_open=True, max_players=32,
                duration_s=7200, workshop_pool_code=None, theme_json=None,
                join_instructions=None, created_at=now, started_at=now, ended_at=None,
                max_team_members=4)
    base.update(over)
    return CompetitionRecord(**base)


def _player(**over):
    now = time.time()
    base = dict(player_id="p1", competition_id="c1", display_name="Ada",
                display_name_norm="ada", status="running", join_code_hash=None,
                join_code_plain="ABCD2345", join_code_expires_at=now + 1800,
                joined_at=now, started_at=now, ends_at=now + 3600, finished_at=None,
                box_id="box-1", claim_url="http://guac/x", claim_uid=None,
                claim_ticket=None, claim_expires_at=None,
                team_token_plain="tok123")
    base.update(over)
    return PlayerRecord(**base)


MEMBERS = [("Grace H.", time.time() - 10), ("w2l2", time.time())]


def test_team_panel_captain_keeps_management_controls():
    html = web.public._team_inner(_comp(), _player(), "csrf", MEMBERS,
                                  "https://x/team/tok123", recovery_code="RC123")
    assert 'value="rotate"' in html
    assert 'value="add"' in html
    assert 'value="remove"' in html
    assert "RC123" in html


def test_team_panel_member_session_is_read_only():
    html = web.public._team_inner(_comp(), _player(), "csrf", MEMBERS,
                                  "https://x/team/tok123", recovery_code="RC123",
                                  is_captain=False, member_handle="w2l2")
    # No captain actions offered...
    assert 'value="rotate"' not in html
    assert 'value="add"' not in html
    assert 'value="remove"' not in html
    assert "RC123" not in html  # recovery code is captain-only anyway
    # ...but the roster and the member's own handle are visible.
    assert "Grace H." in html
    assert "w2l2" in html
    assert "(you)" in html
    assert "Only the captain can manage" in html


def test_home_page_member_session_hides_captain_controls():
    page = web.player.home_competition_page(
        _comp(), _player(), None, [], csrf="c",
        team_members=MEMBERS, team_url="https://x/team/tok123",
        is_captain=False, member_handle="w2l2")
    assert "Rotate team link" not in page
    assert "Only the captain can manage" in page
    assert "w2l2" in page


def test_home_page_captain_session_unchanged():
    page = web.player.home_competition_page(
        _comp(), _player(), None, [], csrf="c",
        team_members=MEMBERS, team_url="https://x/team/tok123")
    assert "Rotate team link" in page


# --- handler-level tests with a real store ----------------------------------

def _rubric(name="Wave3Comp"):
    return {"schema_version": SCHEMA_VERSION, "scenario_name": name,
            "scenario_version": 1, "entries": []}


@pytest.fixture()
def store(tmp_path):
    value = Store(str(tmp_path / "engine.db"))
    scenario_mod.save_scenario_record(value, _rubric(), {}, [])
    return value


@pytest.fixture()
def comp(store):
    created = competition.create_competition(
        store, slug="wave3", name="Wave 3", scenario_name="Wave3Comp",
        scenario_version=1, max_players=8, duration_s=3600,
        workshop_pool_code="POOL1", max_team_members=4)
    store.start_competition(created.id)
    return store.get_competition(created.id)


@pytest.fixture()
def captain(store, comp):
    created, _code, error = competition.create_player_with_code(
        store, comp, "Ada", b"secret")
    assert error is None
    competition.rotate_team_token(store, store.get_player(created.player_id), b"secret")
    return store.get_player(created.player_id)


class _MeHandler(public_routes.PublicRoutesMixin):
    """Minimal public handler; the session tuple is injected directly."""

    def __init__(self, store, session):
        self.store = store
        self.server_secret = b"secret"
        self.client_address = ("127.0.0.1", 12345)
        self.headers = {}
        self.responses = []
        self._session = session

    def _player_session(self):
        return self._session

    def _public_base(self):
        return "https://engine.example"

    def _send_json(self, status, payload):
        self.responses.append(("json", status, payload))

    def _send_html(self, status, body):
        self.responses.append(("html", status, body))


def _me_payload(handler):
    handler._handle_public_me()
    kind, status, payload = handler.responses[-1]
    assert kind == "json" and status == 200
    return payload


def test_public_me_captain_session_reports_captain(store, comp, captain):
    handler = _MeHandler(store, (captain.player_id, None))
    payload = _me_payload(handler)
    assert payload["player"]["player_id"] == captain.player_id
    assert payload["player"]["captain"] is True
    assert payload["player"]["handle"] == ""


def test_public_me_member_session_surfaces_handle(store, comp, captain):
    store.add_team_member(captain.player_id, "Grace H.")
    handler = _MeHandler(store, (captain.player_id, "grace h."))
    payload = _me_payload(handler)
    player = payload["player"]
    # The seat identity is still the captain's (shared seat, authz unchanged)...
    assert player["player_id"] == captain.player_id
    assert player["name"] == "Ada"
    # ...but the member can now tell which handle they hold.
    assert player["captain"] is False
    assert player["handle"] == "Grace H."


def test_session_member_handle_maps_norm_to_display(store, comp, captain):
    store.add_team_member(captain.player_id, "Grace H.")
    handler = _MeHandler(store, None)
    assert handler._session_member_handle(captain.player_id,
                                          (captain.player_id, "grace h.")) == "Grace H."
    assert handler._session_member_handle(captain.player_id,
                                          (captain.player_id, None)) == ""
    assert handler._session_member_handle(captain.player_id, None) == ""
    # Unknown norm falls back to the stored norm rather than crashing.
    assert handler._session_member_handle(captain.player_id,
                                          (captain.player_id, "ghost")) == "ghost"


def test_team_context_flags_member_sessions(store, comp, captain):
    store.add_team_member(captain.player_id, "Grace H.")
    member = _MeHandler(store, (captain.player_id, "grace h."))
    ctx = member._team_context(comp, captain)
    assert ctx["is_captain"] is False
    assert ctx["member_handle"] == "Grace H."
    assert ctx["recovery_code"] == ""  # captain-only

    captain_handler = _MeHandler(store, (captain.player_id, None))
    ctx = captain_handler._team_context(comp, captain)
    assert ctx["is_captain"] is True
    assert ctx["member_handle"] == ""
