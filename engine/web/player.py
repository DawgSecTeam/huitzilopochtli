from engine.web.core import *  # noqa: F401,F403
from engine.web import core as _core
from engine.web.core import __all__ as _all
globals().update({n: getattr(_core, n) for n in _all})
from engine.web.public import _board_table, _claim_retry_form, _join_step_text, _players_joined, _team_inner, _boxes_panels  # noqa


def _run_clock(comp: CompetitionRecord, player: PlayerRecord,
               now: Optional[float] = None):
    """Shared clock computation for the two player run pages: counts to the run's
    own deadline or an earlier scheduled competition end, whichever comes first."""
    now = time.time() if now is None else now
    running = player.status == "running"
    effective_end = competition.effective_run_end(comp, player) if running else None
    remaining = max(0, int((effective_end or 0) - now)) if (running and effective_end) else 0
    end_note = ""
    if effective_end:
        end_note = f"ends {esc(_fmt_ts(effective_end))}"
        if player.ends_at is not None and effective_end != player.ends_at:
            end_note += " (competition end)"
    competition_ends = _competition_ends_line(comp, now)
    if running:
        time_block = _countdown_span(remaining, title=end_note)
    elif player.status == "invited":
        time_block = '<span class="muted small">starts when your box joins</span>'
    else:
        time_block = '<span class="muted">—</span>'
    return time_block, end_note, competition_ends, remaining


def _run_score_block(row: dict, player: PlayerRecord, big_class: str) -> str:
    joined = bool(player.box_id)
    if row:
        for_pts = row.get("forensics_points", 0) or 0
        for_span = f'<span>forensics {esc(for_pts)}</span>' if for_pts else ""
        return (f'<div class="{big_class}">{esc(row.get("total", 0))}</div>'
                f'<div class="scoresplit"><span>hardening {esc(row.get("hardening_points", 0))}</span>'
                f'{for_span}'
                f'<span>services {esc(row.get("service_points", 0))}</span></div>'
                + _ungraded_note(row))
    if joined and player.status == "disqualified":
        return (f'<div class="{big_class} muted">off-board</div>'
                '<div class="muted small">Disqualified: the box keeps '
                'scoring its own report; the board is closed to this run.</div>')
    if joined:
        return (f'<div class="{big_class} muted">—</div>'
                '<div class="muted small">Your box is joined — waiting for its '
                'first engine check-in.</div>')
    return (f'<div class="{big_class} muted">—</div>'
            '<div class="muted small">Not scoring: your box has not joined yet — '
            + _join_step_text() + '</div>')


def player_page(comp: CompetitionRecord, player: PlayerRecord,
                board_row: Optional[dict], claim_url: Optional[str],
                csrf: str = "", admin: bool = False,
                join_code: str = "", team_members=None,
                team_url: str = "", boxes=None) -> str:
    row = board_row or {}
    joined = bool(player.box_id)
    time_block, end_note, competition_ends, _remaining = _run_clock(comp, player)
    score = _run_score_block(row, player, "bigscore")
    join_panel = ""
    if not joined:
        code = (join_code or player.join_code_plain or "").strip()
        code_block = (f'<div class="codebox" aria-label="one-time join code">'
                      f'<code>{esc(code)}</code></div>' if code else
                      '<p class="muted" id="code-wait">Your one-time code is being '
                      'prepared — refresh this page in a moment.</p>')
        join_panel = f'''{callout("warn", "<strong>You have not joined yet.</strong> Your box is not on the board, nothing is scoring, and your clock has not started. Open your VM and join with this code:")}
{code_block}
<p class="small">{_join_step_text()} This page updates when the box
joins.</p>'''
    body = f"""<section class="page-head-row"><div>
<div class="title-line"><h1>{esc(player.display_name)}</h1>{player_badge(player.status)}{'' if joined else '<span class="fullflag">not joined</span>'}</div>
<p class="meta">{esc(comp.name)}</p></div></section>
<div id="run" data-poll="15000">
<section class="card narrow">
{join_panel}
{callout("warn", "<strong>Disqualified.</strong> You keep your box and your clock — work on until the end — but your score will not appear on the leaderboard.") if player.status == "disqualified" else ''}
<div class="row me-top">
<div>{score}</div>
<div class="me-right"><div class="muted small">Time remaining</div>
<div class="bigtime">{time_block}</div>
<div class="muted small">{end_note}</div>
{f'<div class="muted small">Competition {competition_ends}</div>' if competition_ends else ''}</div>
</div>
<dl class="kv">
<dt>Status</dt><dd>{player_badge(player.status)} {esc(player.status.title())}</dd>
<dt>Last check-in</dt><dd>{esc(_rel_ts(row.get("last_checkin")))}</dd>
</dl>
{f'<p><a class="btn primary" href="{esc(claim_url)}" target="_blank" rel="noopener">Open my VM</a></p>' if (claim_url and not boxes) else ''}
{'' if (boxes or player.box_id or player.claim_url or player.claim_ticket) else _claim_retry_form(player, csrf)}
{callout("error", esc(player.claim_error)) if (not boxes and player.claim_error and 'join code' not in player.claim_error.lower()) else ''}
<p><a href="/c/{esc(comp.slug)}">Leaderboard →</a></p>
</section>
{f'<section class="card narrow"><h2>Boxes</h2>{_boxes_panels(comp, player, csrf, boxes)}</section>' if boxes else ''}
{f'<section class="card narrow"><h2>Team</h2>{_team_inner(comp, player, csrf, team_members or [], team_url)}</section>' if player.team_token_plain else ''}
</div>"""
    return layout(player.display_name, body, comp=comp, admin=admin,
                  current="home", refresh=15)


def _home_vm_card(comp: CompetitionRecord, player: PlayerRecord,
                  claim_url: Optional[str], csrf: str) -> str:
    url = claim_url
    if player.box_id:
        note = callout("ok", "Your box is joined — the run is live.")
    elif url:
        note = ('<p class="muted small">Your clock starts when you open it. '
                'The same link re-opens your VM any time while it lives.</p>')
    elif player.claim_ticket:
        note = ('<p class="muted" id="vm-wait">Your VM is being prepared — '
                'this page updates automatically.</p>')
    elif player.claim_error:
        note = callout("error", f"We couldn't prepare your VM: {esc(player.claim_error)}")
    else:
        note = ('<p class="muted" id="vm-wait">Your VM will appear here '
                'automatically — provisioning retries in the background.</p>')
    actions = []
    if url:
        actions.append(f'<a class="btn primary" href="{esc(url)}" target="_blank" '
                       f'rel="noopener">Open my VM</a>')
        actions.append(_copy_btn(url, "Copy link"))
    elif not player.box_id:
        actions.append(_claim_retry_form(player, csrf))
    action_html = (f'<div class="home-actions">{"".join(actions)}</div>'
                   if actions else "")
    fallback = ""
    join_hint = ""
    if not player.box_id:
        code = (player.join_code_plain or "").strip()
        code_block = (f'<div class="codebox"><code>{esc(code)}</code></div>'
                      if code else
                      '<p class="muted" id="code-wait">Your one-time code is '
                      'being prepared — this page updates automatically.</p>')
        join_hint = f'''{callout("warn", "<strong>Not joined yet.</strong> Open your VM and join with this code:")}
{code_block}
<p class="small">{_join_step_text()} Nothing is scoring and your clock has
not started until the box joins.</p>'''
        fallback = (f'<p class="small"><a href="/c/{esc(comp.slug)}/join/success">'
                    'Join instructions</a></p>')
    return f"""<section class="card home-card">
<div class="card-head"><h2>Your VM</h2>{player_badge(player.status)}</div>
{note}{join_hint}{action_html}{fallback}
</section>"""


def _home_leave_card(comp: CompetitionRecord, player: PlayerRecord,
                     leave_csrf: str) -> str:
    if player.status == "running":
        consequence = ("Leaving ends your run immediately, releases your VM, "
                       "and removes you from the leaderboard.")
    else:
        consequence = "Leaving releases your reserved VM and frees your slot."
    return f"""<section class="card home-card leave-card">
<h2>Leave competition</h2>
<p class="muted small">{esc(consequence)} This cannot be undone.</p>
<p class="muted small"><strong>This forfeits the whole team.</strong> The seat
is shared — leaving removes every teammate on the roster with it.</p>
<form method="post" action="/c/{esc(comp.slug)}/leave" class="inline"
      data-confirm="Leave this competition? The whole team (every listed member) is removed with the seat. This cannot be undone.">
<input type="hidden" name="csrf" value="{esc(leave_csrf)}">
<button class="btn danger" type="submit">Leave competition</button>
</form>
</section>"""


def home_competition_page(comp: CompetitionRecord, player: PlayerRecord,
                          board_row: Optional[dict], board_rows: list,
                          claim_url: Optional[str], csrf: str = "",
                          leave_csrf: str = "",
                          player_count: Optional[int] = None,
                          services: Optional[list] = None,
                          admin: bool = False,
                          team_members=None,
                          team_url: str = "",
                          boxes=None) -> str:
    row = board_row or {}
    rows = board_rows or []
    services = (services if services is not None
                else (row.get("services") or []))
    joined = comp.max_players if player_count is None else player_count
    time_block, end_note, competition_ends, _remaining = _run_clock(comp, player)
    if player.box_id:
        score_block = _run_score_block(row, player, "stat-big")
    else:
        # The VM card below carries the join instructions; the strip only
        # needs to say nothing is scoring yet.
        score_block = ('<div class="stat-big muted">—</div>'
                       '<div class="muted small">Not scoring until your box joins.</div>')
    if row:
        board_total = row.get("board_total") or len(rows)
        rank_line = (f'Rank {esc(row.get("rank"))} of {esc(board_total)} on the board'
                     if row.get("rank") and board_total else "On the board")
    else:
        rank_line = "Not on the board yet"
    board = (_board_table(rows[:8]) if rows and not comp.leaderboard_hidden
             else ('<p class="empty muted">Standings are hidden by the '
                   'organizers.</p>' if comp.leaderboard_hidden else
                   '<p class="empty">No scores on the board yet.</p>'))
    vm_url = claim_url or (player.claim_url if not boxes else None)
    strip_actions = ""
    if vm_url and not boxes and player.box_id:
        strip_actions = (f'<a class="btn primary" href="{esc(vm_url)}" target="_blank" '
                         f'rel="noopener">Open my VM</a>{_copy_btn(vm_url, "Copy link")}')
    # The VM card only earns space when there is something to act on: the
    # join code / provisioning state before the box joins, or an error.
    needs_vm_card = (not player.box_id) or bool(player.claim_error)
    vm_card = ""
    if boxes:
        vm_card = _boxes_panels(comp, player, csrf, boxes)
    elif needs_vm_card:
        vm_card = _home_vm_card(comp, player, claim_url, csrf)
    team_block = ""
    if player.team_token_plain:
        team_block = (f'<details class="fold"><summary>Team</summary>'
                      f'{_team_inner(comp, player, csrf, team_members or [], team_url)}</details>')
    facts = (f'''<dl class="kv flat tight">
<dt>Scenario</dt><dd>{esc(comp.scenario_name)}</dd>
<dt>Players</dt><dd>{_players_joined(joined, comp.max_players)}</dd>
<dt>Duration</dt><dd>{esc(_fmt_duration(comp.duration_s))}</dd>
{f'<dt>Ends</dt><dd>{competition_ends}</dd>' if competition_ends else ''}
<dt>Check-in</dt><dd>{esc(_rel_ts(row.get("last_checkin")))}</dd>
</dl>''')
    leave_consequence = ("Leaving ends your run immediately, releases your VM, and "
                         "removes you from the leaderboard."
                         if player.status == "running"
                         else "Leaving releases your reserved VM and frees your slot.")
    leave = (f'''<details class="fold danger-fold"><summary>Leave competition</summary>
<p class="muted small">{esc(leave_consequence)} This cannot be undone.</p>
<p class="muted small"><strong>This forfeits the whole team.</strong> The seat
is shared — leaving removes every teammate on the roster with it.</p>
<form method="post" action="/c/{esc(comp.slug)}/leave" class="inline"
      data-confirm="Leave this competition? The whole team (every listed member) is removed with the seat. This cannot be undone.">
<input type="hidden" name="csrf" value="{esc(leave_csrf)}">
<button class="btn danger sm" type="submit">Leave competition</button>
</form></details>''')
    body = f"""{page_header("", title_html=f"You're in {esc(comp.name)}", badge=comp_badge(comp.status),
                           meta=f'{esc(player.display_name)} · this is your main page while your run is active · <a href="/c/{esc(comp.slug)}">leaderboard</a> · <a href="/c/{esc(comp.slug)}/display">big screen</a>')}
<div id="run" data-poll="15000">
<section class="run-strip" aria-label="Your run">
<div class="rs-score"><div class="rs-label">Your score <span class="muted">{esc(rank_line)}</span></div>{score_block}</div>
<div class="rs-clock"><div class="rs-label">Run clock {player_badge(player.status)}</div><div class="stat-clock">{time_block}</div>
<div class="muted small">{end_note if end_note else 'ends when your run ends'}</div></div>
<div class="rs-svc"><div class="rs-label">Your VM</div>{_service_dots(services)}<div class="rs-actions">{strip_actions}</div></div>
</section>
{vm_card}
<section class="run-cols"><div>
<section class="card home-card home-board"><div class="card-head"><h2>Leaderboard</h2>
<a class="small" href="/c/{esc(comp.slug)}">Full board →</a></div>
{board}</section>
{card("Service uptime", _service_history(services), meta="last 10 check-ins", cls="home-card")}
</div><aside>
{card("Competition", facts, cls="home-card")}
{team_block}
{leave}
</aside></section>
</div>
<p class="home-note">You can join another competition once this run ends.</p>"""
    return layout("My competition", body, comp=comp, admin=admin,
                  current="home", refresh=15)
