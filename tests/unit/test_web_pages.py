"""Engine page contracts for player and admin workflows."""
import time

from engine.store import CompetitionRecord, PlayerRecord
from engine import web


def _admin_page(*a, **k):
    """Render every competition tab stacked so section content is asserted in one place."""
    k.setdefault("tab", "all")
    return web.admin_competition_page(*a, **k)


def _comp(**over):
    now = time.time()
    base = dict(id="c1", slug="demo", name="Demo Cup", scenario_name="demo",
                scenario_version=1, status="live", join_open=True, max_players=32,
                duration_s=7200, workshop_pool_code=None, theme_json=None,
                join_instructions=None, created_at=now, started_at=now, ended_at=None)
    base.update(over)
    return CompetitionRecord(**base)


def _player(**over):
    now = time.time()
    base = dict(player_id="p1", competition_id="c1", display_name="Ada",
                display_name_norm="ada", status="running", join_code_hash=None,
                join_code_plain="ABCD2345", join_code_expires_at=now + 1800,
                joined_at=now, started_at=now, ends_at=now + 3600, finished_at=None,
                box_id="box-1", claim_url="http://guac/x", claim_uid=None,
                claim_ticket=None, claim_expires_at=None)
    base.update(over)
    return PlayerRecord(**base)


def _board_row(**over):
    now = time.time()
    row = dict(player_id="p1", name="Ada", status="running", total=120,
               hardening_points=100, service_points=20, started_at=now,
               ends_at=now + 3600, remaining_s=7199, last_checkin=now - 30,
               services=[{"id": "web", "display": "Demo web", "check_id": "s1",
                          "state": "UP", "accrued_points": 3, "last_changed_at": now,
                          "history": ["UP", "UP", "DOWN", "UP"]},
                         {"id": "ssh", "display": "SSH", "check_id": "s2",
                          "state": "DOWN", "accrued_points": 0, "last_changed_at": now,
                          "history": ["DOWN"] * 10}],
               box_bound=True, rank=1)
    row.update(over)
    return row


def _payload(**over):
    comp = _comp()
    data = dict(competition=dict(id=comp.id, slug=comp.slug, name=comp.name,
                                 scenario_name=comp.scenario_name,
                                 scenario_version=comp.scenario_version,
                                 status=comp.status, join_open=True, max_players=32,
                                 player_count=1, duration_s=comp.duration_s,
                                 started_at=comp.started_at, ended_at=None,
                                 theme={}, join_instructions=None, can_join=True),
                leaderboard=[_board_row()], generated_at=time.time())
    data["competition"].update(over.pop("competition", {}))
    data.update(over)
    return data


def test_accent_text_variants_meet_contrast_on_both_themes():
    for accent in ("#5f4a38", "#c99a62", "#f7e01e", "#2e7d32", "#0d47a1",
                   "#ffffff", "#000000"):
        dark_text = web._readable_text(accent, "dark")
        light_text = web._readable_text(accent, "light")
        assert web._contrast_ratio(dark_text, "#2b251d") >= 4.5, accent
        assert web._contrast_ratio(light_text, "#e6dcc6") >= 4.5, accent
    assert web._readable_text("#c99a62", "dark") == "#c99a62"
    assert web._readable_text("#5f4a38", "light") == "#5f4a38"


def test_screenshot_button_follows_the_board_visibility():
    assert "data-shot" in web.competition_page(_payload())
    hidden = web.competition_page(_payload(competition={"leaderboard_hidden": True}))
    assert "data-shot" not in hidden
    assert "data-shot" not in web.display_page(_payload())


def test_theme_switcher_supports_the_system_preference():
    page = web.layout("T", "<p>x</p>")
    assert 'class="ic-system"' in page
    assert 'aria-pressed="mixed"' in page
    assert "saved==='system'" in web.THEME_INIT
    assert "data-theme-preference" in web.THEME_INIT
    assert "nextTheme" in web.JS
    assert "followSystem" in web.JS
    assert "addEventListener('change',followSystem)" in web.JS


def test_failed_box_shows_a_retry_action():
    player = _player(status="invited", box_id=None, claim_url=None,
                     claim_error="No VMs available right now.")
    panel = web.player_boxes_panel(_comp(), player, "csrf1")
    assert "It will retry automatically" in panel
    assert "Retry VM setup" in panel
    assert 'name="expected_url" value=""' in panel and 'value="csrf1"' in panel


def test_pending_box_polls_without_offering_a_duplicate_claim():
    player = _player(status="invited", box_id=None, claim_url=None, claim_ticket="t1",
                     claim_error="temporary portal error")
    panel = web.player_boxes_panel(_comp(), player, "csrf1")
    assert "Preparing your VM" in panel
    assert 'data-poll="5000"' in panel
    assert "data-claim-form" not in panel and "Open my VM" not in panel


def test_bound_box_remains_openable_until_released():
    player = _player()
    panel = web.player_boxes_panel(_comp(), player, "csrf")
    assert "Box joined" in panel and "Open my VM" in panel
    assert 'data-copy="ABCD2345"' not in panel and "Replace VM" not in panel
    released = web.player_boxes_panel(_comp(), _player(box_released_at=123.0), "csrf")
    assert "VM released" in released
    assert "Open my VM" not in released and "data-poll" not in released


def test_join_form_blocks_a_second_competition():
    other = _comp(id="c2", slug="other", name="Other Cup")
    page = web.join_form_page(_comp(), blocked_comp=other)
    assert "already in Other Cup" in page
    assert 'href="/c/other/me">Go to my run' in page
    assert "<form" not in page


def test_admin_roster_disqualified_player_offers_remove_only():
    dq = _player(status="disqualified")
    page = _admin_page(_comp(), {"leaderboard": []}, [dq], "csrf")
    assert f'action="/admin/players/{dq.player_id}/remove"' in page
    assert 'class="btn danger">Remove</button>' in page
    assert "Disqualify" not in page
    assert "Retry VM" not in page and "Reissue code" not in page
    assert '<span class="muted">–</span></td></tr>' not in page


def test_new_competition_form_dropdown_from_folder():
    page = web.admin_new_competition_page(
        [("Demo Alpha", 2, "/scenarios/alpha"),
         ("Demo Beta", 1, "/scenarios/beta")], "csrf")
    assert 'name="name"' in page
    assert 'name="scenario"' in page and 'value="Demo Alpha|2"' in page
    assert "Demo Alpha</span>" in page and "Demo Alpha v2" not in page
    assert 'name="max_players"' in page and 'name="duration_min"' in page
    assert 'name="accent"' in page
    for gone in ('name="slug"', 'name="workshop_pool_code"',
                 'name="pool_code"', 'Workshop pool',
                 'name="join_instructions"'):
        assert gone not in page
    empty = web.admin_new_competition_page([], "csrf")
    assert "No ranked scenarios found" in empty


def test_workshop_admin_calls_carry_basic_auth(monkeypatch):
    import base64
    from engine import workshop
    seen = {}

    def fake_call(base, method, path, *args, **kw):
        seen.update(method=method, path=path, headers=kw.get("headers"))
        return []

    monkeypatch.setattr(workshop, "_call", fake_call)
    expected = base64.b64encode(b"admin:pw").decode()
    workshop.list_pools("http://portal", "pw")
    assert (seen["method"], seen["path"]) == ("GET", "/api/admin/pools")
    assert seen["headers"]["Authorization"] == f"Basic {expected}"
    workshop.delete_pool("http://portal", "pw", "ABCDE")
    assert (seen["method"], seen["path"]) == ("DELETE", "/api/admin/pools/ABCDE")


def test_public_index_shows_only_live_admins_see_all():
    live = _comp()
    draft = _comp(status="draft", slug="draft-cup", name="Draft Cup")
    ended = _comp(status="ended", slug="old-cup", name="Old Cup")
    public = web.index_page([live, draft, ended], admin_view=False)
    assert "Draft Cup" not in public and "Old Cup" not in public
    assert "Demo Cup" in public
    admin = web.index_page([live, draft, ended], admin_view=True)
    assert "Draft Cup" in admin and "Old Cup" in admin


def test_admin_page_reports_pre_deploy_progress():
    running = _admin_page(
        _comp(), {"leaderboard": []}, [], "csrf",
        warm={"status": "running", "requested": 10, "available": 3, "total": 8})
    assert "Pre-deploying 10 boxes" in running
    assert "Refresh to follow progress" not in running
    fresh = _admin_page(
        _comp(), {"leaderboard": []}, [], "csrf",
        warm={"status": "ready", "requested": 4, "available": 4, "total": 4,
              "finished_at": time.time() - 2})
    assert "Box pre-deployment completed." in fresh
    old = _admin_page(
        _comp(), {"leaderboard": []}, [], "csrf",
        warm={"status": "ready", "requested": 4, "available": 4, "total": 4,
              "finished_at": time.time() - 11})
    assert "Box pre-deployment completed" not in old
    failed = _admin_page(
        _comp(), {"leaderboard": []}, [], "csrf",
        warm={"status": "error", "error": "portal down"})
    assert "portal down" in failed


def test_admin_roster_offers_release_box_only_for_a_bound_claimed_box():
    claimed = _player(claim_uid="u-1")
    page = _admin_page(_comp(), _payload(), [claimed], "csrf")
    assert "release_box" in page
    gone = _player(claim_uid=None, box_released_at=123.0)
    assert "release_box" not in _admin_page(
        _comp(), _payload(), [gone], "csrf")


def test_no_inline_scripts_styles_or_handlers_any_page():
    pages = [
        web.layout("T", "<p>x</p>"),
        web.index_page([_comp()], admin_view=True, players_by_comp={"c1": 1}),
        web.competition_page(_payload()),
        web.display_page(_payload()),
        web.join_form_page(_comp()),
        web.home_competition_page(_comp(), _player(), _board_row(), [], csrf="c"),
        web.login_page("e", csrf="t"),
        web.admin_dashboard_page([_comp()], {"c1": 0}, "c"),
        web.admin_audit_page([], [_comp()]),
        web.admin_new_competition_page([("demo", 1, "boxes/demo")], "c"),
        _admin_page(_comp(), _payload(), [_player()], "c"),
        web.styleguide_page(),
        web.error_page(404, "Nope", "gone", "/"),
    ]
    for page in pages:
        assert "<script>" not in page, "inline script block"
        assert "<style>" not in page, "inline style block"
        assert "onsubmit=" not in page, "inline event handler"
        assert 'src="/static/theme-init.js.' in page
        assert 'href="/static/web.css.' in page and 'src="/static/web.js.' in page


def test_static_assets_round_trip_with_hash_in_url():
    bodies = {"web.css": web.CSS, "web.js": web.JS, "theme-init.js": web.THEME_INIT}
    for logical, body in bodies.items():
        url = web.static_url(logical)
        assert url.startswith(f"/static/{logical}.")
        ctype, served = web.static_asset(url)
        assert served == body
        assert ctype == ("text/css" if logical.endswith(".css")
                         else "application/javascript")
    assert web.static_asset("/static/nope.css.deadbeef") is None


def test_every_live_page_has_a_noscript_refresh_fallback():
    pages = [
        web.index_page([_comp()]),
        web.competition_page(_payload()),
        web.display_page(_payload()),
        web.home_competition_page(_comp(), _player(), None, []),
        web.home_competition_page(_comp(), _player(status="invited", box_id=None,
                                                    claim_url=None), None, []),
    ]
    for page in pages:
        assert '<noscript><meta http-equiv="refresh"' in page


def test_box_panel_refresh_is_independent_of_the_run_and_uses_the_canonical_url():
    player = _player(status="invited", box_id=None, claim_url=None, claim_ticket="t")
    page = web.home_competition_page(_comp(), player, None, [], csrf="c")
    boxes = web.extract_fragment(page, "player-boxes")
    assert boxes and "Preparing your VM" in boxes
    assert 'data-poll="5000"' in boxes and 'data-fragment-url="/c/demo/me"' in boxes
    assert '<div id="run"' not in boxes
    assert 'id="player-boxes"' not in web.extract_fragment(page, "run")
    assert "location.reload" not in web.JS


def test_skip_link_main_landmark_and_scoped_headers():
    page = web.layout("T", "<p>x</p>")
    assert 'class="skip" href="#main"' in page and '<main class="wrap" id="main">' in page
    assert ".skip:focus-visible" in web.CSS
    board = web.competition_page(_payload())
    assert '<th class="r" scope="col">#</th>' in board
    dash = web.admin_dashboard_page([_comp()], {}, "c")
    assert '<th scope="col">Name</th>' in dash


def test_run_dashboard_keeps_the_clock_and_score_after_a_secondary_box_joins():
    row = _board_row()
    player = _player(box_id=None)
    boxes = [
        dict(scenario_name="demo", bound=False, claim_url=None, pending=True,
             error=None, released_at=None),
        dict(scenario_name="other", bound=True, claim_url="http://guac/other",
             pending=False, error=None, released_at=None),
    ]
    home = web.home_competition_page(_comp(), player, row, [row], csrf="c", boxes=boxes)
    assert 'class="cd" role="timer"' in home and "hardening 100" in home
    assert "Rank 1 of 1 on the board" in home
    assert "1 of 2 joined" in home and home.count('data-copy="ABCD2345"') == 1
    assert "Starts when your first box joins" not in home


def test_hidden_board_home_page_uses_board_total():
    row = _board_row(board_total=7)
    home = web.home_competition_page(_comp(leaderboard_hidden=True), _player(),
                                     row, [], csrf="c")
    assert "Rank 1 of 7 on the board" in home
    assert "Standings are hidden" in home


def test_extract_fragment_roundtrip_with_nested_divs():
    page = web.competition_page(_payload())
    frag = web.extract_fragment(page, "board")
    assert frag is not None
    assert frag.startswith('<div id="board" ') and 'data-live="score"' in frag
    assert frag.endswith("</div>")
    assert frag.count("<div") == frag.count("</div>")
    assert "Ada" in frag and "<html" not in frag
    assert web.extract_fragment(page, "nope") is None
    home = web.home_competition_page(_comp(), _player(), _board_row(),
                                     [_board_row()], csrf="c")
    frag = web.extract_fragment(home, "run")
    assert frag and frag.count("<div") == frag.count("</div>")
    assert "run-strip" in frag and "<html" not in frag


def test_the_fallback_names_the_windows_joiner():
    player = _player(status="invited", box_id=None, claim_url="http://g/x")
    page = web.home_competition_page(_comp(), player, None, [], csrf="c")
    assert "huitz join" in page and web.JOIN_ICON_NAME in page
    bound = web.home_competition_page(_comp(), _player(), _board_row(), [], csrf="c")
    assert web.JOIN_ICON_NAME not in bound


def test_tab_forms_post_back_to_their_tab_and_all_view_is_untouched():
    teams = web.admin_competition_page(_comp(), _payload(), [_player()], "csrf",
                                       tab="teams")
    assert 'action="/admin/players/p1/disqualify?tab=teams"' in teams
    assert "?tab=" not in _admin_page(_comp(), _payload(), [_player()], "csrf")


def test_components_escape_their_inputs():
    assert "&lt;b&gt;" in web.empty_state("<b>x</b>", "<b>y</b>")
    assert "&lt;i&gt;" in web.stat("<i>l</i>", "1")
    assert "<script>" not in web.tabs([("a", "<script>", "/x")], "a")
    assert 'role="alert"' in web.callout("error", "boom")
    assert "<details>" in web.callout("warn", "t", details="<ul></ul>")
