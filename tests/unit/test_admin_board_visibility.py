"""A hidden leaderboard is a player-site setting, never an operator blinder.

``leaderboard_hidden`` conceals the standings on ``/c/<slug>`` and the big
screen; the admin console reads the same data the CSV export already reads in
full, so the dashboard card and the roster score column must keep working
while the board is hidden from players.
"""
import json
from types import SimpleNamespace

from engine import competition as comp_mod
from engine.routes.admin import AdminRoutesMixin
from engine.store import Store

RUBRIC = json.dumps({"schema_version": 1, "scenario_name": "box-a",
                     "scenario_version": 1, "entries": []})


def _hidden_board(tmp_path):
    """One scored seat in a competition whose public board is hidden."""
    store = Store(str(tmp_path / "admin-board.db"))
    store.save_scenario("box-a", 1, RUBRIC, "[]")
    comp = store.create_competition(
        "board-comp", "Board", "box-a", 1, 10, 3600, status="live", join_open=True)
    secret = b"a" * 32
    _player, code, err = comp_mod.create_player_with_code(store, comp, "Ada", secret)
    assert err is None
    store.bind_player_box_atomic(comp_mod.hash_join_code(secret, code),
                                 "box-1", "pk-a", "box-a", 1, now=1000.0)
    store.upsert_score("box-1", "box-a", 42)
    store.set_leaderboard_hidden(comp.id, True)
    return store, store.get_competition(comp.id)


class _Handler(AdminRoutesMixin):
    """Enough of the request handler to render one admin page."""

    def __init__(self, store):
        self.store = store
        self.sent = []

    def _send_html(self, status, body):
        self.sent.append((status, body))

    def _public_base(self):
        return "http://engine.test"


def _page(tmp_path, tab):
    store, comp = _hidden_board(tmp_path)
    handler = _Handler(store)
    handler._render_admin_competition(SimpleNamespace(csrf_token="c"), comp.id,
                                      tab=tab)
    status, body = handler.sent[0]
    assert status == 200
    return body


def test_hiding_the_board_still_conceals_the_public_payload(tmp_path):
    store, comp = _hidden_board(tmp_path)
    assert comp.leaderboard_hidden is True
    assert comp_mod.leaderboard_payload(store, comp)["leaderboard"] == []


def test_admin_overview_shows_the_board_while_hidden(tmp_path):
    page = _page(tmp_path, "overview")
    assert "Ada" in page and "42" in page
    assert "Hidden on the player site" in page


def test_admin_roster_scores_while_hidden(tmp_path):
    page = _page(tmp_path, "teams")
    assert "Ada" in page and "42" in page


def test_admin_json_detail_shows_the_board_while_hidden(tmp_path):
    store, comp = _hidden_board(tmp_path)
    payload = _Handler(store)._admin_competition_payload(comp)
    assert [row["name"] for row in payload["leaderboard"]] == ["Ada"]
    # The flag still mirrors the player-site view for a caller that wants it.
    mirror = _Handler(store)._admin_competition_payload(comp, include_hidden=False)
    assert mirror["leaderboard"] == []
