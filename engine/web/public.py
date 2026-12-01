from engine.web.core import *  # noqa: F401,F403
from engine.web import core as _core
from engine.web.core import __all__ as _all
globals().update({n: getattr(_core, n) for n in _all})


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
<div id="home" data-poll="15000">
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
        if viewer_comp.id == comp["id"]:
            return (callout("ok", "You're in this competition.") +
                    '<a class="btn primary" href="/">Go to my run</a>')
        return (f'<p class="muted small">You\'re in {esc(viewer_comp.name)} — '
                'one competition at a time.</p><a class="btn" href="/">Go to my run</a>')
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


def _leader_row(r: dict) -> str:
    return f"""<tr>
<td class="rank" data-th="#">{esc(r['rank'])}</td>
<td data-th="Player"><div class="pname"><strong>{esc(r['name'])}</strong>{player_badge(r['status'])}</div></td>
<td class="r" data-th="Score">{_score_cell(r)}</td>
<td data-th="Services up">{_service_dots(r.get("services"))}</td>
<td class="num r" data-th="Time">{_time_cell(r)}</td></tr>"""


def _board_table(rows: list, empty: str = "No players yet.") -> str:
    body_rows = "".join(_leader_row(r) for r in rows) \
        or f'<tr><td colspan="5" class="empty" data-th="">{esc(empty)}</td></tr>'
    return (f'<div class="table-wrap"><table><thead><tr>'
            f'<th class="r" scope="col">#</th><th scope="col">Player</th><th class="r" scope="col">Score</th>'
            f'<th scope="col">Services up</th><th class="r" scope="col">Time</th></tr></thead>'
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
            rows,
            empty=("No scored runs — reserved seats that never bound a box are not listed."
                   if comp["status"] == "ended" else "No players yet."))
    shot_btn = ('' if comp.get("leaderboard_hidden") else
                ('<button type="button" class="btn" data-shot '
                 'title="Copy an image of the leaderboard to the clipboard" '
                 'aria-label="Copy an image of the leaderboard to the clipboard">'
                 '<span>Screenshot</span></button>'))
    body = f"""{hdr}
{note}
<div id="board" data-poll="{refresh * 1000}">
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
    board = "".join(f"""<div class="display-row{' top' if i < 3 else ''}">
<span class="rank">{esc(r['rank'])}</span>
<span class="name">{esc(r['name'])}</span>
<span class="score">{esc(r['total'])}</span>
<span class="time">{_time_cell(r)}</span>
<span class="svcs-cell">{_service_dots(r.get('services'))}</span>
</div>""" for i, r in enumerate(rows)) or '<p class="empty">Waiting for players…</p>'
    if comp.get("leaderboard_hidden"):
        board = '<p class="empty muted">Standings are hidden by the organizers.</p>'
    end_line = _scheduled_end_line(comp)
    body = f"""<div id="board" data-poll="5000">
<section class="display-head">
<div class="title-line"><h1>{esc(comp['name'])}</h1>{comp_badge(comp['status'])}</div>
<div class="display-clock">{esc(len(rows))} on the board{end_line}</div>
</section>
<section class="display-board">{board}</section>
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
{callout("warn", f"You're already in {esc(blocked_comp.name)}. A player can compete in only one competition at a time — finish or leave your current run before joining another.")}
<div class="actions"><a class="btn primary" href="/">Go to my run</a>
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
<input type="hidden" name="recover" value="1">
<label>Seat name<input name="name" maxlength="40" required value="{esc(recoverable_name)}"></label>
<button class="btn primary" type="submit">That's me — recover my seat</button>
</form>
<p class="muted small">Recovery re-links this browser to that still-empty seat
(only a seat without a VM can be recovered; a live run needs the organizer).</p>
</section>"""
    body = f"""{page_header(f"Join {comp.name}", meta="Enter the name your competitors will see. You will get a VM link and a one-time code to run inside the box.", crumbs=crumbs(("Competitions", "/"), (comp.name, f"/c/{comp.slug}"), ("Join", "")))}
<div class="card narrow stack">
{_stepper(1)}
{callout("error", esc(error)) if error else ""}
<form method="post" action="/c/{esc(comp.slug)}/join" class="stack">
<label>Display name<input name="name" maxlength="40" required autofocus placeholder="e.g. Ada" value="{esc(submitted_name)}"></label>
<button class="btn primary" type="submit">Join and get my box</button>
</form>
<p class="muted small">Display names may contain spaces; they are trimmed and
matched case-insensitively. Each name seats exactly one player and stays
reserved for them until an admin frees the seat. By joining you agree to
compete on a disposable ranked box. A seat is a team: teammates join it
through your team link, and multi-box competitions bind one box per
scenario with the same join code on one shared clock. One competition at
a time. Provisioning your VM can take a minute.</p>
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
    body = f"""{page_header(f"Join {player.display_name}", meta=f"A team in {esc(comp.name)} invited you. You share their boxes, their score and their clock — your name joins the team roster.", crumbs=crumbs(("Competitions", "/"), (comp.name, f"/c/{comp.slug}"), ("Team invite", "")))}
<section class="card narrow stack">
{callout("error", esc(error)) if error else ""}
<form method="post" action="{url}" class="stack">
<input type="hidden" name="csrf" value="{esc(csrf)}">
<label>Your name<input name="name" maxlength="60" required autofocus placeholder="e.g. Grace H." value="{esc(submitted_name)}"></label>
<button class="btn primary" type="submit">Join the team</button>
</form>
<p class="muted small">This name is listed on the team roster only — it never
takes a competition seat, a VM or a join code. Everyone on the team shares
one run: same boxes, same score, same clock.</p>
</section>"""
    return layout(f"Join {comp.name}", body, comp=comp, current="home")


def _claim_retry_form(player: PlayerRecord, csrf: str,
                      scenario: Optional[str] = None,
                      has_claim: bool = False) -> str:
    scen = (f'<input type="hidden" name="scenario" '
            f'value="{esc(scenario)}">' if scenario else "")
    confirm = (' data-confirm="Request a new VM? Your current VM link will be replaced."'
               if (has_claim or (scenario is None and bool(player.claim_url))) else "")
    return f"""<form method="post" action="/api/public/join/{esc(player.player_id)}/claim" class="inline"{confirm}>
<input type="hidden" name="csrf" value="{esc(csrf)}">{scen}
<button class="btn" type="submit">Get a new VM</button></form>"""


def _post_run_phrase() -> str:
    """The access-window sentence for player pages (engine-receipt wording)."""
    grace = claims.post_run_grace_s()
    minutes = int(round(grace / 60)) if grace >= 30 else 0
    if minutes < 1:
        return ("Scoring stops when your clock ends; the box is shut down "
                "and deleted right after.")
    return (f"Scoring stops when your clock ends; the box then stays up "
            f"for {minutes} more minutes to investigate before it is shut "
            f"down and deleted.")


def _team_inner(comp: CompetitionRecord, player: PlayerRecord, csrf: str,
                members: list, team_url: str) -> str:
    if not player.team_token_plain:
        return ""
    url = team_url or f"/c/{esc(comp.slug)}/team/{esc(player.team_token_plain)}"
    rows = "".join(
        f'<li><span>{esc(handle)}</span>'
        f'<form method="post" action="/c/{esc(comp.slug)}/team" class="inline"'
        f' data-confirm="Remove {esc(handle)} from the team?">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="action" value="remove">'
        f'<input type="hidden" name="handle" value="{esc(handle)}">'
        f'<button class="btn ghost sm" type="submit">Remove</button></form></li>'
        for handle, _added in members)
    rows = (f'<li><span>{esc(player.display_name)} <span class="muted small">'
            f'(captain)</span></span></li>') + rows
    cap = max(1, comp.max_team_members)
    count = len(members) + 1
    return f"""<p class="small">Teammates who open this link pick a name and
join this roster — same seat, same boxes, same clock. Rotating invalidates
the old link at once.</p>
<p><code>{esc(url)}</code> {_copy_btn(url, "Copy link")}</p>
<form method="post" action="/c/{esc(comp.slug)}/team" data-confirm="Rotate the team invite link? The old link will stop working immediately.">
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


def join_success_page(comp: CompetitionRecord, player: PlayerRecord,
                      join_code: str = "", csrf: str = "",
                      admin: bool = False, team_members=None,
                      team_url: str = "", boxes=None) -> str:
    code = join_code or player.join_code_plain or ""
    url = player.claim_url
    bound = bool(player.box_id)
    pending = bool(player.claim_ticket and not url)
    err = (player.claim_error or "").strip()
    competition_ends = _competition_ends_line(comp)

    parts = []
    if player.status == "disqualified":
        parts.append(callout("warn",
                             "<strong>Disqualified.</strong> You keep your box and your clock — work on until the end — but your score will not appear on the leaderboard."))
    if url:
        parts.append(
            f'<div class="vm-actions"><a class="btn primary" href="{esc(url)}" '
            f'target="_blank" rel="noopener">Open my VM</a> '
            f'{_copy_btn(url, "Copy link")}</div>')
    if bound:
        parts.append(callout("ok", "Your box is joined — the run is live."))
        if player.ends_at:
            parts.append(
                f'<p class="muted small">Run ends {esc(_fmt_ts(player.ends_at))}. '
                f'{_post_run_phrase()}</p>')
        parts.append(f'<p class="actions"><a class="btn" href="/c/{esc(comp.slug)}/me">My status</a> '
                     f'<a class="btn ghost" href="/c/{esc(comp.slug)}">Leaderboard</a></p>')
    elif url:
        parts.append('<p class="muted small">Your clock starts when you open it. '
                     'The same link re-opens your VM any time while it lives.</p>')
    elif pending:
        parts.append('<p class="muted" id="vm-wait">Your VM is being prepared — '
                     'this page updates automatically.</p>')
        parts.append(_claim_retry_form(player, csrf))
    elif err:
        parts.append(callout("error", f"We couldn't prepare your VM: {esc(err)}"))
        parts.append(_claim_retry_form(player, csrf))
    else:
        parts.append('<p class="muted" id="vm-wait">Your VM will appear here '
                     'automatically — provisioning retries in the background.</p>')
        parts.append(_claim_retry_form(player, csrf))
    step1 = "".join(parts)

    vm_poll = ""
    if not bound:
        boxes_sig = (json.dumps([
            [b.get("scenario_name"), bool(b.get("bound")),
             b.get("claim_url") or "", b.get("error") or ""]
            for b in boxes
        ]) if boxes else "")
        vm_poll = (f'<div id="vm-poll" hidden data-pid="{esc(player.player_id)}"'
                   f' data-url="{esc(url or "")}" data-err="{esc(err)}"'
                   f' data-code-exp="{esc(player.join_code_expires_at or 0)}"'
                   f' data-boxes="{esc(boxes_sig)}"></div>')

    codebox = (f'<div class="codebox"><code id="joincode">{esc(code)}</code>'
               f'{_copy_btn(code, "Copy code")}</div>' if code else
               '<p class="muted small">No fallback code is available.</p>')
    fallback = f"""<li><h2>Join from inside the VM</h2>
<p class="small">In a terminal in the VM, run this (or run
<code>huitz join</code> alone and enter the code when it asks):</p>
<pre><code>huitz join {esc(code)}</code></pre>
{codebox}
<p class="small">{_JOIN_WINDOWS_NOTE}</p>
<p class="small">The code is single-use and expires; this page updates itself
when it does.</p></li>"""

    team = _team_inner(comp, player, csrf, team_members or [], team_url)
    meta = (f'Competition: {esc(comp.name)} · your clock starts when you open the VM.'
            f'{f" · Competition {competition_ends}" if competition_ends else ""}')
    vm_step = (f'<li><h2>Your boxes</h2>{_boxes_panels(comp, player, csrf, boxes)}</li>'
               if boxes else f'<li><h2>Your VM</h2>{step1}</li>')
    body = f"""{page_header(f"You're in, {player.display_name}", badge=comp_badge(comp.status), meta=meta, crumbs=crumbs(("Competitions", "/"), (comp.name, f"/c/{comp.slug}"), ("Join", "")))}
<section class="card narrow stack">
{_stepper(3 if bound else 2)}
<ol class="steps">
{vm_step}{vm_poll}
{fallback if (code and not bound) else ''}
{f'<li><h2>Invite your team</h2>{team}</li>' if team else ''}
<li><h2>Watch the board</h2>
<p><a href="/c/{esc(comp.slug)}">Leaderboard</a> · <a href="/c/{esc(comp.slug)}/me">My status</a></p></li>
</ol>
</section>"""
    return layout("You're in", body, comp=comp, admin=admin, current="home",
                  refresh=None if bound else 5)


#: The name boxbuilder's Windows install puts on the VM's desktop
#: (packaging/huitz-join-win.pyw is what it launches).
JOIN_ICON_NAME = "Join Competition Box"

#: The Windows half of the join instructions, shared so no page can lose it.
#: Not decoration: a Windows box has no `huitz` command at all (no PATH shim
#: -- packaging/README.md) and joining there needs the elevated token only the
#: desktop joiner raises, so a page that says only "run `huitz join`" strands
#: every Windows player on "The term 'huitz' is not recognized" with their
#: clock never having started.
_JOIN_WINDOWS_NOTE = (
    'On a Windows box there is no <code>huitz</code> command: double-click '
    f'<strong>{JOIN_ICON_NAME}</strong> on the VM desktop and enter the code '
    'there (it asks for administrator rights, because joining starts the '
    'scoring service).')


def _join_step_text() -> str:
    return ('Open a terminal in the VM, run <code>huitz join</code>, and enter '
            'the code when it asks. ' + _JOIN_WINDOWS_NOTE)


def _boxes_panels(comp: CompetitionRecord, player: PlayerRecord, csrf: str,
                   boxes: list) -> str:
    """One VM card per lineup entry; the one-time join code belongs to the SEAT,
    not a box, so it is shown once above the cards."""
    parts = []
    unbound = [b for b in boxes if not b["bound"]]
    if unbound and player.join_code_plain:
        parts.append(f"""<section class="card home-card">
<div class="card-head"><h2>Join your boxes</h2>{player_badge(player.status)}</div>
{callout("warn", "<strong>Not every box is joined yet.</strong> Open a box's VM, run <code>huitz join</code> in its terminal, and enter this code — it works on every box of this competition:")}
<div class="codebox"><code>{esc(player.join_code_plain)}</code></div>
<p class="small">{_JOIN_WINDOWS_NOTE}</p>
</section>""")
    for b in boxes:
        if b["bound"]:
            note = (callout("ok", "Joined — this box is live.")
                    if not b["released_at"] else
                    '<p class="muted small">Released.</p>')
        elif b["claim_url"]:
            note = ('<p class="muted small">Opening starts scoring for this '
                    'box. Your team clock runs from your first joined box.</p>')
        elif b["pending"]:
            note = '<p class="muted">This box is being prepared.</p>'
        elif b["error"]:
            note = callout("error", f"We couldn't prepare this box: {esc(b['error'])}")
        else:
            note = ('<p class="muted">This box will appear automatically — '
                    'provisioning retries in the background.</p>')
        actions = []
        if b["claim_url"] and not b["bound"]:
            actions.append(f'<a class="btn primary" href="{esc(b["claim_url"])}" '
                           f'target="_blank" rel="noopener">Open VM</a>')
            actions.append(_copy_btn(b["claim_url"], "Copy link"))
            actions.append(_claim_retry_form(player, csrf,
                                            scenario=b["scenario_name"],
                                            has_claim=True))
        elif b["claim_url"]:
            actions.append(f'<a class="btn" href="{esc(b["claim_url"])}" '
                           f'target="_blank" rel="noopener">Open VM</a>')
        elif not b["bound"]:
            actions.append(_claim_retry_form(player, csrf,
                                             scenario=b["scenario_name"]))
        act = (f'<div class="home-actions">{"".join(actions)}</div>'
               if actions else "")
        parts.append(f"""<section class="card home-card">
<div class="card-head"><h2>Box · {esc(b["scenario_name"])}</h2></div>
{note}{act}
</section>""")
    return "".join(parts)
