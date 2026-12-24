from typing import Optional

from engine.store import CompetitionRecord, PlayerRecord
from engine.web.core import (
    _accent,
    _copy_btn,
    _fmt_duration,
    _scheduled_end_line,
    _score_cell,
    _service_dots,
    _time_cell,
    button,
    callout,
    comp_badge,
    crumbs,
    empty_state,
    esc,
    layout,
    page_header,
    player_badge,
    sanitize_accent,
)


def _players_joined(joined, max_players) -> str:
    if max_players and int(max_players) > 0:
        return f"{esc(joined)} of {esc(max_players)} joined"
    return f"{esc(joined)} joined"


def _players_capacity(max_players) -> str:
    if max_players and int(max_players) > 0:
        return f"up to {esc(max_players)} players"
    return "unlimited players"


def _comp_cards(comps: list, players_by_comp: Optional[dict] = None,
                show_status: bool = True,
                empty: str = "No open competitions.",
                empty_title: str = "No open competitions",
                empty_action: str = "") -> str:
    if not comps:
        return empty_state(empty_title, empty if empty != empty_title else "",
                           empty_action)
    counts = players_by_comp or {}
    rows = []
    for c in comps:
        joined = counts.get(c.id)
        full = (c.status == "live" and c.max_players > 0
                and joined is not None and joined >= c.max_players)
        join = ""
        if c.status == "live" and c.join_open and not full:
            join = f'<a class="btn primary" href="/c/{esc(c.slug)}/join">Join</a>'
        if c.status == "ended":
            meta = "finished"
        elif joined is not None:
            meta = f"{_players_joined(joined, c.max_players)} · {_fmt_duration(c.duration_s)} runs"
            if full:
                meta += ' · <span class="fullflag">full</span>'
        else:
            meta = f"{_fmt_duration(c.duration_s)} runs · {_players_capacity(c.max_players)}"
        badge = comp_badge(c.status) if show_status else ""
        accent = sanitize_accent(_accent(c))
        rows.append(f"""<article class="comp-card" style="--accent:{esc(accent)}">
<div class="comp-title-line"><h2><a href="/c/{esc(c.slug)}">{esc(c.name)}</a></h2>{badge}</div>
<p class="comp-meta">{meta}</p>
<div class="foot-row"><a class="btn ghost" href="/c/{esc(c.slug)}">Leaderboard</a>{join}</div>
</article>""")
    return '<section class="comp-cards">' + "".join(rows) + "</section>"


def index_page(comps: list, admin_view: bool = False,
               players_by_comp: Optional[dict] = None) -> str:
    live = [c for c in comps if c.status == "live"]
    empty_action = (button("Create a competition", kind="primary",
                           href="/admin/competitions/new") if admin_view else "")
    body = f"""{page_header("Competitions", meta="Pick a competition to see its leaderboard or join a run.")}
<div id="home" data-poll="15000" data-live="score">
<h2 class="section-title">Live</h2>{_comp_cards(live, players_by_comp, show_status=False,
                                                  empty="Check back soon, or ask your organizer for a join link.",
                                                  empty_action=empty_action)}"""
    if admin_view:
        other = [c for c in comps if c.status != "live"]
        if other:
            body += f"""
<h2 class="section-title">Other competitions</h2>{_comp_cards(other, players_by_comp)}"""
    body += "</div>"
    return layout("Competitions", body, admin=admin_view, current="home",
                  refresh=15)


def _join_box(comp: dict, viewer_comp: Optional[CompetitionRecord] = None) -> str:
    if viewer_comp is not None:
        run_url = f"/c/{esc(viewer_comp.slug)}/me"
        if viewer_comp.id == comp["id"]:
            return (callout("ok", "You're in this competition.") +
                    f'<a class="btn primary" href="{run_url}">Go to my run</a>')
        return (f'<p class="muted small">You\'re already in {esc(viewer_comp.name)}.</p>'
                f'<a class="btn" href="{run_url}">Go to my run</a>')
    if comp["status"] == "live" and comp["join_open"] and \
            (comp["max_players"] <= 0 or comp["player_count"] < comp["max_players"]):
        return f'<a class="btn primary" href="/c/{esc(comp["slug"])}/join">Join this competition</a>'
    if comp["status"] == "live" and comp["join_open"] and comp["max_players"] \
            and comp["player_count"] >= comp["max_players"]:
        return '<p class="fullnote">Competition is full</p>'
    if comp["status"] == "ended":
        return ""
    reason = {"draft": "Competition hasn't started."}.get(comp["status"], "Joins are closed.")
    return f'<span class="muted small">{esc(reason)}</span>'


def _leader_row(r: dict, scoring: Optional[list], show_services: bool) -> str:
    services = (f'<td data-th="Services up">{_service_dots(r.get("services"))}</td>'
                if show_services else "")
    return f"""<tr>
<td class="rank" data-th="#">{esc(r['rank'])}</td>
<td data-th="Player"><div class="pname"><strong>{esc(r['name'])}</strong>{player_badge(r['status'])}</div></td>
<td class="r" data-th="Score">{_score_cell(r, scoring)}</td>
{services}
<td class="num r" data-th="Time">{_time_cell(r)}</td></tr>"""


def _board_table(rows: list, empty: str = "No players yet.", *,
                 scoring: Optional[list] = None) -> str:
    show_services = ("services" in scoring if scoring is not None
                     else any(r.get("services") for r in rows))
    service_heading = '<th scope="col">Services up</th>' if show_services else ""
    body_rows = "".join(_leader_row(r, scoring, show_services) for r in rows) \
        or f'<tr><td colspan="{5 if show_services else 4}" class="empty" data-th="">{esc(empty)}</td></tr>'
    return (f'<div class="table-wrap"><table><thead><tr>'
            f'<th class="r" scope="col">#</th><th scope="col">Player</th><th class="r" scope="col">Score</th>'
            f'{service_heading}<th class="r" scope="col">Time</th></tr></thead>'
            f'<tbody>{body_rows}</tbody></table></div>')


def _stepper(step: int) -> str:
    steps = [(1, "Name"), (2, "Code"), (3, "Box")]
    items = "".join(
        f'<li{" aria-current=step" if n == step else ""}><b>{n}</b><span>{label}</span></li>'
        for n, label in steps)
    return f'<ol class="stepper" aria-label="Join progress">{items}</ol>'


def competition_page(data: dict, *, refresh: int = 5,
                     viewer_comp: Optional[CompetitionRecord] = None,
                     admin: bool = False) -> str:
    comp = data["competition"]
    rows = data["leaderboard"]
    join_box = _join_box(comp, viewer_comp)
    full = (comp["status"] == "live" and comp["max_players"] > 0
            and comp["player_count"] >= comp["max_players"])
    full_flag = ' · <span class="fullflag">full</span>' if full else ""
    # Reserved seats that never got a VM, named apart from joined: the board
    # lists a player only once a box is bound.
    waiting = int(comp.get("waiting_count") or 0)
    waiting_line = (f' · {esc(waiting)} waiting for a VM'
                    if waiting and comp["status"] == "live" else "")
    meta = (f'{_players_joined(comp["player_count"], comp["max_players"])}'
            f'{waiting_line} · {_fmt_duration(comp["duration_s"])} runs'
            f'{full_flag} · <a href="/c/{esc(comp["slug"])}/display">Big screen</a>'
            f'{_scheduled_end_line(comp)}')
    note = (callout("info", esc(comp.get("join_instructions") or ""))
            if comp.get("join_instructions") else "")
    paused_note = (callout("warn", "<strong>Competition paused.</strong> Scoring and VM access are stopped; scores and clocks are preserved.")
                   if comp.get("paused") else "")
    hdr = page_header(
        comp["name"],
        badge=comp_badge(comp["status"]),
        meta=meta,
        actions=f'<div class="joinbox">{join_box}</div>' if join_box else "",
        crumbs=crumbs(("Competitions", "/"), (comp["name"], "")))
    if comp.get("leaderboard_hidden"):
        board_body = empty_state("Standings are hidden",
                                 "Standings are hidden by the organizers.")
    else:
        board_body = _board_table(
            rows, scoring=comp.get("scoring"),
            empty=("No scored runs. Only teams that bound a box appear here."
                   if comp["status"] == "ended" else "No players yet."))
    shot_btn = ('' if comp.get("leaderboard_hidden") else
                ('<button type="button" class="btn" data-shot '
                 'title="Copy an image of the leaderboard to the clipboard" '
                 'aria-label="Copy an image of the leaderboard to the clipboard">'
                 '<span>Screenshot</span></button>'))
    comp_key = comp.get("id") or comp.get("slug") or ""
    body = f"""{hdr}
{paused_note}
{note}
<div id="board" data-poll="{refresh * 1000}" data-live="score" data-comp="{esc(comp_key)}">
<section class="board"><div class="board-head"><h2>Leaderboard</h2>
{shot_btn}
</div>
{board_body}
</section>
</div>"""
    accent = (comp.get("theme") or {}).get("accent")
    return layout(comp["name"], body, refresh=refresh, accent=accent,
                  admin=admin, current="home")


def display_page(data: dict) -> str:
    comp = data["competition"]
    rows = data["leaderboard"][:10]
    scoring = comp.get("scoring")
    show_services = ("services" in scoring if scoring is not None
                     else any(r.get("services") for r in rows))
    board = "".join(f"""<div class="display-row{' top' if i < 3 else ''}">
<span class="rank">{esc(r['rank'])}</span>
<span class="name">{esc(r['name'])}</span>
<span class="score">{esc(r['total'])}</span>
<span class="time">{_time_cell(r)}</span>
{f'<span class="svcs-cell">{_service_dots(r.get("services"))}</span>' if show_services else ''}
</div>""" for i, r in enumerate(rows)) or '<p class="empty">Waiting for players…</p>'
    if comp.get("leaderboard_hidden"):
        board = '<p class="empty muted">Standings are hidden by the organizers.</p>'
    end_line = _scheduled_end_line(comp)
    comp_key = comp.get("id") or comp.get("slug") or ""
    body = f"""<div id="board" data-poll="5000" data-live="score" data-comp="{esc(comp_key)}">
<section class="display-head">
<div class="title-line"><h1>{esc(comp['name'])}</h1>{comp_badge(comp['status'])}</div>
<div class="display-clock">{esc(len(rows))} on the board{end_line}{' · PAUSED' if comp.get('paused') else ''}</div>
</section>
<section class="display-board{' no-services' if not show_services else ''}">{board}</section>
</div>"""
    accent = (comp.get("theme") or {}).get("accent")
    return layout(comp["name"], body, refresh=5, body_class="display", accent=accent, chrome=False)


def join_form_page(comp: CompetitionRecord, error: str = "",
                   closed_notice: str = "",
                   blocked_comp: Optional[CompetitionRecord] = None,
                   admin: bool = False,
                   recoverable_name: Optional[str] = None,
                   submitted_name: str = "") -> str:
    hdr = page_header(
        f"Join {comp.name}",
        crumbs=crumbs(("Competitions", "/"), (comp.name, f"/c/{comp.slug}"), ("Join", "")))
    if blocked_comp is not None:
        body = f"""{hdr}
<section class="card narrow stack">
{callout("warn", f"You're already in {esc(blocked_comp.name)}. Finish or leave your current run before joining another competition.")}
<div class="actions"><a class="btn primary" href="/c/{esc(blocked_comp.slug)}/me">Go to my run</a>
<a class="btn ghost" href="/c/{esc(blocked_comp.slug)}">Its leaderboard</a></div>
</section>"""
        return layout(f"Join {comp.name}", body, comp=comp, admin=admin,
                      current="home")
    if closed_notice:
        body = f"""{hdr}
<section class="card narrow center stack">
{empty_state(closed_notice, "", button("Back to the leaderboard", kind="default", href=f"/c/{comp.slug}"))}
</section>"""
        return layout(f"Join {comp.name}", body, comp=comp, admin=admin,
                      current="home")
    # Seat recovery: a reserved-but-never-bound seat whose owner lost the
    # cookie is otherwise unreachable; honored only while the seat has no box.
    recovery = ""
    if recoverable_name:
        recovery = f"""<section class="card narrow stack">
<h2>Recover your seat</h2>
<form method="post" action="/c/{esc(comp.slug)}/recover" class="stack">
<label>Recovery code<input name="recovery_code" required autocomplete="off"></label>
<label>Seat name<input name="name" maxlength="40" required value="{esc(recoverable_name)}"></label>
<button class="btn primary" type="submit">Recover my seat</button>
</form>
<p class="muted small">Use the recovery code from the captain’s dashboard or ask the organizer.</p>
</section>"""
    body = f"""{page_header(f"Join {comp.name}", meta="Enter the name your competitors will see. Your VM link will appear on your run dashboard.", crumbs=crumbs(("Competitions", "/"), (comp.name, f"/c/{comp.slug}"), ("Join", "")))}
<div class="card narrow stack">
{callout("error", esc(error)) if error else ""}
<form method="post" action="/c/{esc(comp.slug)}/join" class="stack">
<label>Display name<input name="name" maxlength="40" required autofocus placeholder="e.g. Ada" value="{esc(submitted_name)}"></label>
<button class="btn primary" type="submit">Join and get my box</button>
</form>
<p class="muted small">Names may contain spaces and are matched case-insensitively.
You can invite teammates from your dashboard. Preparing a VM may take a few minutes.</p>
</div>{recovery}"""
    return layout(f"Join {comp.name}", body, comp=comp, admin=admin,
                  current="home")


def team_join_page(comp: CompetitionRecord, player: PlayerRecord, csrf: str,
                   error: str = "", blocked_msg: str = "",
                   submitted_name: str = "") -> str:
    hdr = page_header(
        f"Join {player.display_name}",
        crumbs=crumbs(("Competitions", "/"), (comp.name, f"/c/{comp.slug}"), ("Team invite", "")))
    if blocked_msg:
        body = f"""{hdr}
<section class="card narrow stack">
{callout("warn", esc(blocked_msg))}
<div class="actions"><a class="btn primary" href="/">Go to my run</a></div>
</section>"""
        return layout(f"Join {comp.name}", body, comp=comp, current="home")
    url = f"/c/{esc(comp.slug)}/team/{esc(player.team_token_plain or '')}"
    body = f"""{page_header(f"Join {player.display_name}", meta=f"A team in {esc(comp.name)} invited you to share its boxes, score, and clock.", crumbs=crumbs(("Competitions", "/"), (comp.name, f"/c/{comp.slug}"), ("Team invite", "")))}
<section class="card narrow stack">
{callout("error", esc(error)) if error else ""}
<form method="post" action="{url}" class="stack">
<input type="hidden" name="csrf" value="{esc(csrf)}">
<label>Your name<input name="name" maxlength="60" required autofocus placeholder="e.g. Grace H." value="{esc(submitted_name)}"></label>
<button class="btn primary" type="submit">Join the team</button>
</form>
<p class="muted small">Your name appears on the roster under the team’s
existing competition seat.</p>
</section>"""
    return layout(f"Join {comp.name}", body, comp=comp, current="home")


def _team_inner(comp: CompetitionRecord, player: PlayerRecord, csrf: str,
                members: list, team_url: str, recovery_code: str = "",
                is_captain: bool = True, member_handle: str = "") -> str:
    if not player.team_token_plain:
        return ""
    url = team_url or f"/c/{esc(comp.slug)}/team/{esc(player.team_token_plain)}"
    if is_captain:
        rows = "".join(
            f'<li><span>{esc(handle)}</span>'
            f'<form method="post" action="/c/{esc(comp.slug)}/team" class="inline"'
            f' data-confirm="Remove {esc(handle)} and replace the team invite link?">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="action" value="remove">'
            f'<input type="hidden" name="handle" value="{esc(handle)}">'
            f'<button class="btn ghost sm" type="submit">Remove</button></form></li>'
            for handle, _added in members)
    else:
        # Teammate session: read-only roster. The server already refuses
        # captain actions for member sessions (403); the page must not offer
        # them either (wave-2 finding W2L-3).
        def _row(handle: str, _added) -> str:
            you = ' <span class="muted small">(you)</span>' if (
                member_handle and handle == member_handle) else ""
            return f'<li><span>{esc(handle)}{you}</span></li>'
        rows = "".join(_row(handle, added) for handle, added in members)
    rows = (f'<li><span>{esc(player.display_name)} <span class="muted small">'
            f'(captain)</span></span></li>') + rows
    cap = max(1, comp.max_team_members)
    count = len(members) + 1
    recovery = ""
    if is_captain and recovery_code:
        recovery = (f'<p>Seat recovery code <code>{esc(recovery_code)}</code> '
                    f'{_copy_btn(recovery_code, "Copy recovery code")}</p>')
    if not is_captain:
        you = (f'You are joined as <b>{esc(member_handle)}</b>. ' if member_handle else
               'You are joined as a teammate. ')
        return f"""<p class="small">{you}Only the captain can manage the
roster and the invite link; the server refuses those actions for teammate
sessions.</p>
<p><code>{esc(url)}</code> {_copy_btn(url, "Copy link")}</p>
<h3>Team <span class="muted small">{count}/{cap}</span></h3>
<ul>{rows or '<li class="muted small">No teammates listed yet.</li>'}</ul>"""
    return f"""{recovery}<p class="small">Teammates who open this link pick a name and
join this roster and share the seat’s boxes and clock. Rotating replaces the link
and signs teammates out.</p>
<p><code>{esc(url)}</code> {_copy_btn(url, "Copy link")}</p>
<form method="post" action="/c/{esc(comp.slug)}/team" data-confirm="Replace the team invite link and sign teammates out?">
<input type="hidden" name="csrf" value="{esc(csrf)}">
<input type="hidden" name="action" value="rotate">
<button class="btn" type="submit">Rotate team link</button></form>
<h3>Team <span class="muted small">{count}/{cap}</span></h3>
<ul>{rows or '<li class="muted small">No teammates listed yet.</li>'}</ul>
<p class="muted small">Add by hand (teammates can also add themselves with
the link):</p>
<form method="post" action="/c/{esc(comp.slug)}/team" class="warm-form">
<input type="hidden" name="csrf" value="{esc(csrf)}">
<input type="hidden" name="action" value="add">
<label class="small grow">Teammate handle<input type="text" name="handle" maxlength="60" placeholder="teammate handle" required></label>
<button class="btn" type="submit">Add</button></form>"""
