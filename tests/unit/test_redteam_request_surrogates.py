"""Focused regressions for malformed Unicode on public request paths."""
from types import SimpleNamespace

from engine import claims
from engine.routes.public import PublicRoutesMixin, _check_claims_csrf, _form_text
from engine.server import Handler


def test_form_text_converts_and_rejects_lone_surrogates():
    assert _form_text({"name": "Ada"}, "name") == "Ada"
    assert _form_text({"name": "Bad\ud800"}, "name") == ""


def test_public_claims_csrf_rejects_malformed_tokens_without_raising():
    secret = b"test-secret-that-is-long-enough"
    player_id = "player-1"
    valid = claims.player_csrf(secret, player_id)
    assert _check_claims_csrf(secret, player_id, valid)
    assert not _check_claims_csrf(secret, player_id, "\ud800")
    assert not _check_claims_csrf(secret, player_id, "non-ascii-\u00e9")
    assert not _check_claims_csrf(secret, player_id, [valid])


def test_server_csrf_handles_lone_surrogate_and_array_tokens():
    handler = SimpleNamespace(headers={})
    session = SimpleNamespace(csrf_token="expected-token")
    assert not Handler._check_csrf(
        handler, session, {"csrf": "\ud800"})
    assert not Handler._check_csrf(
        handler, session, {"csrf": ["expected-token"]})
    assert Handler._check_csrf(
        handler, session, {"csrf": "expected-token"})


def test_public_join_rejects_surrogate_name_before_rendering(monkeypatch):
    captured = {}

    class Store:
        def get_competition_by_slug(self, _slug):
            return comp

    comp = SimpleNamespace(id="comp-1", slug="comp", name="Competition",
                           status="live")

    class Harness(PublicRoutesMixin):
        def __init__(self):
            self.store = Store()
            self.server_secret = b"test-secret-that-is-long-enough"

        def _rate_limited(self, _action=None):
            return False

        def _same_origin_post(self):
            return True

        def _read_form(self):
            return {"name": "Bad\ud800"}

        def _current_player(self):
            return None, None

        def _send_html(self, status, body):
            captured["status"] = status
            captured["body"] = body

    def create_player(_store, _comp, name, _secret):
        captured["name"] = name
        return None, None, "Name is required."

    monkeypatch.setattr("engine.routes.public.competition.create_player_with_code",
                        create_player)
    monkeypatch.setattr("engine.routes.public.web.join_form_page",
                        lambda _comp, error=None, **kwargs: error or "join page")
    Harness()._handle_public_join("comp")
    assert captured["name"] == ""
    assert captured["status"] == 400


def test_team_manage_rejects_member_session_before_form_processing():
    comp = SimpleNamespace(id="comp-1", slug="comp", name="Competition",
                           status="live")
    player = SimpleNamespace(player_id="player-1", status="invited")
    captured = {}

    class Store:
        def get_competition_by_slug(self, _slug):
            return comp

        def atomic(self):
            raise AssertionError("member session must not enter the atomic block")

    class Harness(PublicRoutesMixin):
        def __init__(self):
            self.store = Store()

        def _current_player(self):
            return player, comp

        def _player_session(self):
            return player.player_id, "member-handle"

        def _read_form(self):
            raise AssertionError("member session must be rejected before form parsing")

        def _send_html(self, status, body):
            captured["status"] = status
            captured["body"] = body

        def _redirect(self, *_args, **_kwargs):
            captured["redirected"] = True

    Harness()._handle_team_manage("comp")
    assert captured["status"] == 403
    assert "Captain access required" in captured["body"]
    assert "redirected" not in captured
