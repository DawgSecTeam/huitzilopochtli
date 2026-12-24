import time
from typing import Optional

from engine import claims, competition, pools
from engine.store import CompetitionRecord, PlayerRecord
from engine.web.core import (
    _competition_ends_line,
    _copy_btn,
    _countdown_span,
    _fmt_countdown,
    _fmt_duration,
    _fmt_ts,
    _rel_ts,
    _score_parts,
    _service_dots,
    _service_history,
    _ungraded_note,
    button,
    callout,
    card,
    comp_badge,
    esc,
    layout,
    page_header,
    player_badge,
)
from engine.web.public import _board_table, _players_joined, _team_inner


def _run_clock(comp: CompetitionRecord, player: PlayerRecord,
               now: Optional[float] = None):
    """Count down to the seat's deadline or an earlier competition end."""
    now = time.time() if now is None else now
    is_paused = competition.paused(comp)
    running = comp.status == "live" and player.status in ("running", "disqualified")
    effective_end = (competition.projected_run_end(comp, player, now)
                     if running else None)
    remaining = max(0, int((effective_end or 0) - now)) if (running and effective_end) else 0
    end_note = ""
    if is_paused:
        end_note = "Paused by the organizers; your clock and access are frozen."
    elif effective_end:
        end_note = f"ends {esc(_fmt_ts(effective_end))}"
        if player.ends_at is not None and effective_end != player.ends_at:
            end_note += " (competition end)"
    competition_ends = "" if is_paused else _competition_ends_line(comp, now)
    if running:
        if is_paused:
            # Static: the remaining time is measured at the pause, not now.
            time_block = (f'<span class="tag muted">Paused</span> '
                          f'<span class="muted small">{esc(_fmt_countdown(remaining))} left</span>')
        else:
            time_block = _countdown_span(remaining, title=end_note)
    elif comp.status == "live" and player.status == "invited":
        time_block = '<span class="muted small">Starts when your first box joins</span>'
    else:
        time_block = '<span class="muted">–</span>'
    return time_block, end_note, competition_ends, remaining


def _run_score_block(row: dict, player: PlayerRecord, big_class: str,
                     scoring: Optional[list] = None) -> str:
    joined = bool(player.started_at or player.box_id)
    if row:
        parts = "".join(f"<span>{part}</span>" for part in _score_parts(row, scoring))
        split = f'<div class="scoresplit">{parts}</div>' if parts else ""
        return (f'<div class="{big_class}">{esc(row.get("total", 0))}</div>'
                f'{split}{_ungraded_note(row)}')
    if joined and player.status == "disqualified":
        return (f'<div class="{big_class} muted">off-board</div>'
                '<div class="muted small">Disqualified: the box keeps '
                'scoring its own report; the board is closed to this run.</div>')
    if joined:
        return (f'<div class="{big_class} muted">–</div>'
                '<div class="muted small">Your box is joined. Waiting for its first engine check-in.</div>')
    return f'<div class="{big_class} muted">–</div>'


JOIN_ICON_NAME = "Join Competition Box"


def _claim_form(player: PlayerRecord, csrf: str, scenario: Optional[str],
                url: str, control_id: str) -> str:
    scen = (f'<input type="hidden" name="scenario" value="{esc(scenario)}">'
            if scenario else "")
    confirm = (' data-confirm="Replace this VM? You will lose access to the current VM."'
               if url else "")
    label = "Replace VM" if url else "Retry VM setup"
    kind = "ghost" if url else "default"
    return f"""<form method="post" action="/api/public/join/{esc(player.player_id)}/claim"
      class="inline" data-claim-form{confirm}>
<input type="hidden" name="csrf" value="{esc(csrf)}">{scen}
<input type="hidden" name="expected_url" value="{esc(url)}">
{button(label, kind=kind, extra=f' id="{esc(control_id)}"')}</form>"""


def player_boxes_panel(comp: CompetitionRecord, player: PlayerRecord, csrf: str,
                       boxes: Optional[list] = None) -> str:
    multi = bool(boxes)
    if not multi:
        boxes = [{
            "scenario_name": None,
            "bound": bool(player.box_id),
            "claim_url": player.claim_url,
            "pending": bool(player.claim_ticket),
            "error": player.claim_error,
            "released_at": player.box_released_at,
        }]
    joined = sum(b["bound"] for b in boxes)
    paused = competition.paused(comp)
    claimable = (not paused and joined < len(boxes)
                 and claims._claim_open(comp, player))
    has_access = any(b["claim_url"] and not b["released_at"] for b in boxes)
    update = (' data-poll="5000"' if claimable else ' data-poll="15000"'
              if has_access else "")
    title = "Your boxes" if multi else "Your VM"
    progress = f'<span class="muted small">{joined} of {len(boxes)} joined</span>' if multi else ""
    cards = []
    for index, box in enumerate(boxes):
        scenario = box["scenario_name"]
        url = box["claim_url"] or ""
        releasing = box.get("releasing")
        can_claim = (
            claimable and not box["bound"] and not box["released_at"] and not releasing
        )
        heading = f'<h3>{esc(scenario)}</h3>' if multi else ""
        actions = []
        if paused and not box["bound"] and not box["released_at"]:
            note = "Access paused by the organizers."
        elif box["released_at"]:
            note = "VM released."
        elif releasing:
            note = "Releasing VM."
        elif box["bound"]:
            note = "Box joined."
        elif not can_claim:
            note = "VM setup closed."
        elif url:
            note = "Ready to open."
        elif box["pending"] or not box["error"]:
            note = "Preparing your VM. This usually takes a few minutes."
        else:
            note = "VM setup hit a problem. It will retry automatically."
        if (comp.status == "live" and not paused and url
                and not box["released_at"] and not releasing):
            label = "Open VM" if multi else "Open my VM"
            actions.extend((
                f'<a id="box-open-{index}" class="btn primary" href="{esc(url)}" '
                f'target="_blank" rel="noopener">{label}</a>',
                _copy_btn(url, "Copy link", control_id=f"box-copy-{index}"),
            ))
        if can_claim and (url or (box["error"] and not box["pending"])):
            actions.append(_claim_form(player, csrf, scenario, url, f"box-retry-{index}"))
        act = f'<div class="home-actions">{"".join(actions)}</div>' if actions else ""
        cards.append(f'<div class="box-entry">{heading}<p class="muted small">{note}</p>{act}</div>')
    help_block = ""
    if paused:
        help_block = ('<p class="muted small box-help">The organizers paused '
                      'this competition. Scoring is stopped and your VM, '
                      'clock and score are preserved; access returns when '
                      'they resume.</p>')
    elif claimable:
        code = player.join_code_plain
        code_block = (f'<div class="join-code"><code>{esc(code)}</code>'
                      f'{_copy_btn(code, "Copy code", control_id="box-code-copy")}</div>'
                      if code else '<p class="muted small">Waiting for a join code.</p>')
        shared_note = " The same code works on every box." if multi else ""
        help_block = f"""<div class="box-help">
<div><h3>Manual join</h3>
<p class="muted small">If your box doesn’t join automatically, enter this code inside the VM.
On Windows, open <strong>{JOIN_ICON_NAME}</strong> on the desktop.
On Linux, run <code>huitz join</code> in a terminal.{shared_note}</p></div>
{code_block}</div>"""
    elif comp.status == "live" and joined and has_access:
        minutes = round(pools.post_run_grace_s() / 60)
        access_note = (f"VM access continues for {minutes} minutes after your run ends."
                       if minutes > 0 else "VM access ends when your run ends.")
        help_block = f'<p class="muted small box-help">Scoring stops when your clock ends. {access_note}</p>'
    return f"""<div id="player-boxes" class="card home-card" role="region"
    aria-labelledby="player-boxes-title" tabindex="-1"{update}
    data-fragment-url="/c/{esc(comp.slug)}/me">
<div class="card-head"><h2 id="player-boxes-title">{title}</h2>{progress}</div>
<div class="box-list">{"".join(cards)}</div>{help_block}
</div>"""


def home_competition_page(comp: CompetitionRecord, player: PlayerRecord,
                          board_row: Optional[dict], board_rows: list,
                          csrf: str = "",
                          player_count: Optional[int] = None,
                          services: Optional[list] = None,
                          admin: bool = False,
                          team_members=None,
                          team_url: str = "",
                          boxes=None, recovery_code: str = "",
                          scoring: Optional[list] = None,
                          is_captain: bool = True,
                          member_handle: str = "") -> str:
    row = board_row or {}
    rows = board_rows or []
    services = (services if services is not None
                else (row.get("services") or []))
    joined = comp.max_players if player_count is None else player_count
    time_block, end_note, competition_ends, _remaining = _run_clock(comp, player)
    score_block = _run_score_block(row, player, "stat-big", scoring)
    service_strip = service_card = ""
    if services:
        service_strip = ('<div class="rs-svc"><div class="rs-label">Services</div>'
                         f'{_service_dots(services)}</div>')
        service_card = card("Service uptime", _service_history(services),
                            meta="last 10 check-ins", cls="home-card")
    if row:
        board_total = row.get("board_total") or len(rows)
        rank_line = (f'Rank {esc(row.get("rank"))} of {esc(board_total)} on the board'
                     if row.get("rank") and board_total else "On the board")
    else:
        rank_line = "Not on the board yet"
    board = (_board_table(rows[:8], scoring=scoring) if rows and not comp.leaderboard_hidden
             else ('<p class="empty muted">Standings are hidden by the '
                   'organizers.</p>' if comp.leaderboard_hidden else
                   '<p class="empty">No scores on the board yet.</p>'))
    boxes_block = player_boxes_panel(comp, player, csrf, boxes)
    team_block = ""
    if player.team_token_plain:
        team_block = (f'<details class="fold"><summary>Team</summary>'
                      f'{_team_inner(comp, player, csrf, team_members or [], team_url, recovery_code, is_captain=is_captain, member_handle=member_handle)}</details>')
    facts = (f'''<dl class="kv flat tight">
<dt>Scenario</dt><dd>{esc(comp.scenario_name)}</dd>
<dt>Players</dt><dd>{_players_joined(joined, comp.max_players)}</dd>
<dt>Duration</dt><dd>{esc(_fmt_duration(comp.duration_s))}</dd>
{f'<dt>Ends</dt><dd>{competition_ends}</dd>' if competition_ends else ''}
<dt>Last check-in</dt><dd>{esc(_rel_ts(row.get("last_checkin")))}</dd>
</dl>''')
    leave_consequence = ("Ends your run, releases your VM, and removes you from the board."
                         if player.status == "running"
                         else "Releases your reserved VM and frees your slot.")
    leave = (f'''<details class="fold danger-fold"><summary>Leave competition</summary>
<p class="muted small">{esc(leave_consequence)} Forfeits the whole team and cannot be undone.</p>
<form method="post" action="/c/{esc(comp.slug)}/leave" class="inline"
      data-confirm="Leave this competition? The whole team (every listed member) is removed with the seat. This cannot be undone.">
<input type="hidden" name="csrf" value="{esc(csrf)}">
<button class="btn danger sm" type="submit">Leave competition</button>
</form></details>''' if competition.is_active_player(player, comp) else "")
    end_line = f'<div class="muted small">{end_note}</div>' if end_note else ""
    paused_banner = (callout("warn", "<strong>Competition paused.</strong> Scoring is stopped and your VM access is cut. Your clock, box and score are preserved; the organizers will resume.")
                     if competition.paused(comp) else "")
    disqualified = (callout("warn", "<strong>Disqualified.</strong> You keep your box and your clock. Your score will not appear on the leaderboard.")
                    if player.status == "disqualified" else "")
    body = f"""{page_header("", title_html=f"You're in {esc(comp.name)}", badge=comp_badge(comp.status),
                           meta=f'{esc(player.display_name)} · <a href="/c/{esc(comp.slug)}">leaderboard</a> · <a href="/c/{esc(comp.slug)}/display">big screen</a> · <span class="live-ind" data-live-ind>live</span>')}
<div aria-live="polite">{boxes_block}<p id="claim-feedback" class="error" hidden></p></div>
<div id="run" data-poll="15000" data-live="score" data-comp="{esc(comp.id)}" data-fragment-url="/c/{esc(comp.slug)}/me">
{paused_banner}{disqualified}
<section class="run-strip{' no-services' if not services else ''}" aria-label="Your run">
<div class="rs-score"><div class="rs-label">Your score <span class="muted">{esc(rank_line)}</span></div>{score_block}</div>
<div class="rs-clock"><div class="rs-label">Run clock {player_badge(player.status)}</div><div class="stat-clock">{time_block}</div>{end_line}</div>
{service_strip}
</section>
<section class="run-cols"><div>
{service_card}
<section class="card home-card home-board"><div class="card-head"><h2>Leaderboard</h2>
<a class="small" href="/c/{esc(comp.slug)}">Full board →</a></div>
{board}</section>
</div><aside>
{card("Competition", facts, cls="home-card")}
{team_block}
{leave}
</aside></section>
</div>"""
    return layout("My competition", body, comp=comp, admin=admin,
                  current="run", refresh=15)
