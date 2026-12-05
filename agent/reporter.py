"""Static HTML report renderer. See architecture.md §13.

Scoring/data-driven fragments only; the visual shell lives in
agent/report_page.py, the derived facts in agent/board.py (shared with
the huitz CLI and the report.json snapshot)."""
import html
import math
import time

from agent import board as board_mod
from agent.report_page import (
    accent_css, countdown_script, masthead_html, page_shell, tabs_script,
)
from common.schema import Mode, SLA_HISTORY_MAX, ScoreBreakdown

REFRESH_SECONDS = 15  # display refresh only, never a scoring input

# ~70s = the timer's observed fire cadence; a countdown estimate, never a
# scoring input.
_HONOR_INTERVAL_S = 70

def _fmt_time(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))

def _render_hardening_cards(b) -> str:
    """Show only passed findings and incurred penalties."""
    if not b.has_hardening:
        return ""
    def _li(title_esc: str, pts: int) -> str:
        if pts > 0:
            pts_html = f'<span class="pts pos">+{html.escape(str(pts))} pts</span>'
        elif pts < 0:
            pts_html = f'<span class="pts neg">{html.escape(str(pts))} pts</span>'
        else:
            pts_html = '<span class="pts muted">—</span>'
        return f'<li><span class="found-title">{title_esc}</span>{pts_html}</li>'

    if b.fixed:
        vuln_items = "\n".join(
            _li(html.escape(str(v.title)), v.points) for v in b.fixed
        )
    else:
        vuln_items = '<li class="muted"><em>No vulnerabilities fixed yet</em></li>'

    if b.penalties:
        pen_items = "\n".join(
            _li(html.escape(str(p.title)), p.points) for p in b.penalties
        )
        pen_header = f"Penalties &mdash; {len(b.penalties)}"
    else:
        pen_items = '<li class="muted"><em>No penalties</em></li>'
        pen_header = "Penalties &mdash; 0"

    if b.remaining > 0:
        remaining_html = f'<p class="muted remaining">{b.remaining} issue(s) remain.</p>'
    elif b.all_fixed:
        remaining_html = '<p class="muted remaining">All scored issues fixed</p>'
    else:
        remaining_html = ""

    return f"""
  <section class="card">
    <h2><span class="icon ok">✓</span> Vulnerabilities Fixed — {b.vulns_fixed} of {b.vulns_total}</h2>
    <ul>
      {vuln_items}
    </ul>
    {remaining_html}
  </section>
  <section class="card penalties">
    <h2><span class="icon warn">⚠</span> {pen_header}</h2>
    <ul>
      {pen_items}
    </ul>
  </section>"""


def _render_config_cards(b) -> str:
    hardening_cards = _render_hardening_cards(b)
    forensics_card = ""
    if b.forensics:
        def _forensics_li(f) -> str:
            if f.answered:
                pts_html = (
                    '<span class="pts pos">+'
                    f'{html.escape(str(f.points))} pts</span>'
                )
                icon = '<span class="icon ok">&#10003;</span> '
            elif f.submitted and f.graded:
                pts_html = '<span class="pts warn">0 pts</span>'
                icon = ('<span class="icon warn" title="your answer was '
                        'recorded but did not match">&#10007;</span> ')
            elif f.submitted:
                pts_html = '<span class="pts muted">0 pts</span>'
                icon = '<span class="icon muted">&#8230;</span> '
            else:
                pts_html = '<span class="pts muted">0 pts</span>'
                icon = ""
            return (
                f'<li><span class="found-title">{icon}'
                f'{html.escape(str(f.question))}</span>{pts_html}</li>'
            )

        forensics_items = "\n".join(_forensics_li(f) for f in b.forensics)
        submitted_suffix = ""
        if b.forensics_submitted > b.forensics_earned:
            submitted_suffix = (
                f' &middot; {b.forensics_submitted} answered'
            )
        forensics_card = f"""
  <section class="card forensics">
    <h2><span class="icon warn">&#128269;</span> Forensics &mdash; {b.forensics_earned} of {len(b.forensics)} correct{submitted_suffix}</h2>
    <ul>
      {forensics_items}
    </ul>
    <p class="muted remaining">Type your answers into Forensics-Questions.txt &mdash; they are re-graded automatically. &#10003; correct; &#10007; answered but not correct.</p>
  </section>"""

    if not (hardening_cards or forensics_card):
        return ""
    return f'<div class="cards">{hardening_cards}{forensics_card}</div>'

def _render_honor_board(score: ScoreBreakdown, b) -> str:
    """CyberPatriot-style honor board: positive-only, derived by board.py.

    Only passed vulns and incurred penalties surface; forensics get their own
    card, excluded from the vulns-fixed count."""
    fraction = progress = ""
    if b.vulns_total:
        max_label = (f" / {b.max_possible} max"
                     if b.max_possible and b.max_possible != b.total else "")
        fraction = (f'<div class="fraction">{b.vulns_fixed} of {b.vulns_total} fixed'
                    f'{max_label}</div>')
        progress = f"""
<div class="progress" role="progressbar" aria-valuenow="{b.progress_pct}" aria-valuemin="0" aria-valuemax="100" aria-label="Hardening progress">
  <div class="fill" style="width: {b.progress_pct}%"></div>
</div>"""

    return f"""
<div class="score-header">
  <div>
    <div class="total">Total: {html.escape(str(b.total))}<span class="total-suffix"> pts</span></div>
    {fraction}
  </div>
  <div class="countdown-wrap">
    <div class="countdown-label">Next check in</div>
    <div id="countdown" class="countdown" role="timer">--:--</div>
  </div>
</div>
{progress}
{_render_config_cards(b)}
<p class="stamp honor-stamp">Last checked: {html.escape(_fmt_time(score.computed_at))} &middot; Honor mode</p>
"""

def _render_delta_banner(score_delta, has_hardening: bool) -> str:
    """One-run score-change banner ("" when None/0): the visual twin of the
    sound + toast, shown only on the run right after the change."""
    try:
        # Coerce defensively: a hostile value degrades to no banner, not markup.
        score_delta = int(score_delta)
    except (TypeError, ValueError):
        return ""
    if not score_delta:
        return ""
    if score_delta > 0:
        return (
            f'<div class="delta-banner up" role="status">&#9650; +'
            f"{html.escape(str(score_delta))} pts since the last grading pass</div>"
        )
    detail = (" &mdash; penalty: a scored setting was undone or a new issue introduced"
              if has_hardening else " since the last grading pass")
    return ('<div class="delta-banner down" role="alert">&#9660; '
            f"{html.escape(str(score_delta))} pts{detail}</div>")

def _render_event_bar(rank, rank_total, run_ends_at,
                      last_confirmed_at) -> "tuple[str, str]":
    """Ranked-only top bar (html, countdown_script); metrics may be absent.

    The clock is engine-relative and anchored at render time: a skewed box
    clock must not move the event's end."""
    metrics = []
    script = ""
    run_end = None
    try:
        candidate = float(run_ends_at)
        if math.isfinite(candidate):
            run_end = candidate
    except (TypeError, ValueError):
        run_end = None
    if run_end is not None:
        reference = (last_confirmed_at if last_confirmed_at is not None
                     else time.time())
        try:
            remaining_s = max(0, run_end - float(reference))
        except (TypeError, ValueError):
            remaining_s = 0
        now = time.time()
        script = countdown_script(
            now + remaining_s, now,
            element_id="event-countdown",
            done_text="0:00:00 \u2014 run over",
            show_hours=True,
        )
        metrics.append(f"""<div class="event-metric">
  <div class="event-label">Time remaining</div>
  <div id="event-countdown" class="event-value" role="timer">--:--</div>
  <div class="muted small">ends {html.escape(_fmt_time(run_end))}</div>
</div>""")
    if rank is not None:
        total_html = (
            f'<span class="event-of"> of {html.escape(str(rank_total))}</span>'
            if rank_total is not None else ""
        )
        metrics.append(f"""<div class="event-metric">
  <div class="event-label">Scoreboard position</div>
  <div class="event-value">{html.escape(str(rank))}{total_html}</div>
  <div class="muted small">as of last check-in</div>
</div>""")
    if not metrics:
        return "", ""
    return (f'<section class="event-bar" aria-label="Event status">'
            f'{"".join(metrics)}</section>', script)

def _service_state_label(state: str) -> str:
    return {"UP": "Clean", "DOWN": "Down"}.get((state or "").upper(), "Pending")

def _render_service_ticks(service) -> str:
    """One block per engine-scored check-in, oldest -> newest, always
    SLA_HISTORY_MAX slots wide: missing history shows as hollow slots, never
    invented UP/DOWN (the portal reads the same bounded ring)."""
    states = list(getattr(service, "history", None) or [])[-SLA_HISTORY_MAX:]
    padded = [None] * (SLA_HISTORY_MAX - len(states)) + states
    blocks = []
    labels = []
    for state in padded:
        if state is None:
            blocks.append('<span class="tick void" title="No tick yet"></span>')
            labels.append("no tick")
            continue
        state = str(state).upper()
        label = _service_state_label(state)
        labels.append(label)
        blocks.append(
            f'<span class="tick {state.lower()}" title="{html.escape(label)}"></span>'
        )
    aria = (f"Last {SLA_HISTORY_MAX} check-ins: " + ", ".join(labels))
    return (
        f'<span class="ticks" role="img" aria-label="{html.escape(aria)}">'
        f'{"".join(blocks)}</span>'
        f'<span class="ticks-label">last {SLA_HISTORY_MAX}</span>'
    )

def _render_uptime_panel(board) -> str:
    """Current service status + recent tick history (ranked tab 2)."""
    services = board.services
    total = len(services)
    clean = board.services_clean
    if clean == total:
        pill = '<span class="status-pill up">Clean</span>'
        summary = ("The scored service is up." if total == 1
                   else f"All {total} scored services are up.")
    elif not any(s.state in ("UP", "DOWN") for s in services):
        pill = '<span class="status-pill">Pending</span>'
        summary = "Waiting for service checks."
    elif clean or any(s.state != "DOWN" for s in services):
        pill = '<span class="status-pill down">Degraded</span>'
        summary = f"{clean} of {total} scored services are up."
    else:
        pill = '<span class="status-pill down">Down</span>'
        summary = ("The scored service is down." if total == 1
                   else f"All {total} scored services are down.")

    rows = []
    for service in services:
        state = (service.state or "").upper()
        state_cls = state.lower() if state in ("UP", "DOWN") else "unknown"
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(service.title))}</td>"
            f'<td><span class="state {state_cls}">'
            f"{html.escape(_service_state_label(state))}</span></td>"
            f'<td class="num">{html.escape(str(service.accrued_points))}</td>'
            f"<td>{_render_service_ticks(service)}</td>"
            "</tr>"
        )
    return f"""
<div class="uptime-summary">{pill}<span class="muted">{html.escape(summary)}</span></div>
<div class="table-wrap">
<table class="uptime">
  <caption>Scored service uptime</caption>
  <thead>
    <tr><th scope="col">Service</th><th scope="col">Current</th><th class="num" scope="col">Uptime pts</th>
        <th scope="col">Recent checks</th></tr>
  </thead>
  <tbody>
    {"".join(rows)}
  </tbody>
</table>
</div>
<p class="muted small">Each block is one engine-scored check-in &mdash;
left is oldest, right is the latest. Uptime points accrue while a service
stays up.</p>
"""

def _render_ranked_detail(board, config_html: str, uptime_html: str) -> str:
    """Show two tabs when both panels have content."""
    if not uptime_html:
        return config_html
    if not config_html:
        return f'<section class="card">{uptime_html}</section>'
    if board.has_hardening and board.forensics:
        config_label = "Configuration &amp; forensics"
    else:
        config_label = "Configuration" if board.has_hardening else "Forensics"
    return f"""
<div class="tabs" data-tabs>
  <div class="tablist" role="tablist" aria-label="Ranked score detail">
    <button type="button" class="tab" role="tab" id="tab-config"
            aria-controls="panel-config" aria-selected="true" tabindex="0">
      {config_label}</button>
    <button type="button" class="tab" role="tab" id="tab-uptime"
            aria-controls="panel-uptime" aria-selected="false" tabindex="-1">
      Service uptime</button>
  </div>
  <section class="tabpanel" id="panel-config" role="tabpanel"
           aria-labelledby="tab-config" tabindex="0">
    {config_html}
  </section>
  <section class="tabpanel" id="panel-uptime" role="tabpanel"
           aria-labelledby="tab-uptime" tabindex="0" hidden>
    {uptime_html}
  </section>
</div>
"""

def render_report(score: ScoreBreakdown, mode: Mode,
                   last_confirmed_at: float | None, theme: dict | None = None,
                   manifest=None, honor_interval_s: int | None = None,
                   next_checkin_s: int | None = None,
                   score_delta: int | None = None,
                   rank: int | None = None,
                   rank_total: int | None = None,
                   run_ends_at: float | None = None,
                   disqualified: bool = False,
                   evidence=None) -> str:
    """Render ScoreBreakdown to a self-contained HTML string.

    Positive-only in BOTH modes: no per-check table, failed check ids/reasons
    never surface (spoiler contract, §13). Countdowns are render-time
    remainders so a stale file reads 00:00. Ranked adds the event bar and the
    uptime tab; theme re-brands; evidence lights forensics submitted-state."""
    theme = theme or {}
    mode_label = html.escape(mode.value if hasattr(mode, "value") else str(mode))

    raw_title = str(theme.get("title") or score.scenario_name)
    organization = theme.get("organization")
    logo_b64 = theme.get("logo_b64")
    accent_css_block = accent_css(theme.get("accent"))

    masthead = masthead_html(raw_title, organization, logo_b64)
    sub_html = f'<p class="sub">mode: {mode_label}</p>'

    is_ranked = mode == Mode.RANKED
    is_honor = not is_ranked
    awaiting_engine = is_ranked and last_confirmed_at is None
    body_suffix_html = ""

    if awaiting_engine:
        body_main = (
            '<div class="pending">submitted &mdash; awaiting engine</div>'
        )
    else:
        board = board_mod.build_board(score, manifest, evidence)
        delta_html = _render_delta_banner(score_delta, board.has_hardening)
        if is_honor:
            body_main = delta_html + _render_honor_board(score, board)
            interval = honor_interval_s if honor_interval_s is not None else _HONOR_INTERVAL_S
            try:
                interval = int(interval)
                if interval <= 0:
                    interval = _HONOR_INTERVAL_S
            except Exception:
                interval = _HONOR_INTERVAL_S
            target_epoch = float(score.computed_at) + interval
            body_suffix_html = countdown_script(target_epoch, time.time())
        else:
            # Ranked is positive-only too: never render the per-check result
            # table — a failed check row is the answer key.
            config_html = _render_config_cards(board)
            uptime_html = _render_uptime_panel(board) if board.services else ""
            stamp_html = ""
            if last_confirmed_at is not None:
                stamp_html = (
                    '<p class="stamp">last confirmed by engine at '
                    f'{html.escape(_fmt_time(last_confirmed_at))} '
                    '&mdash; this is the engine\'s authoritative score.</p>'
                )
            rank_countdown_block = ""
            rank_countdown_script = ""
            if next_checkin_s is not None and last_confirmed_at is not None:
                try:
                    nci = int(next_checkin_s)
                    if nci > 0:
                        target_epoch = float(last_confirmed_at) + nci
                        rank_countdown_block = '<div class="countdown-wrap"><div class="countdown-label">Next check-in in</div><div id="countdown" class="countdown" role="timer">--:--</div></div>'
                        rank_countdown_script = countdown_script(target_epoch, time.time())
                    else:
                        target_epoch = None
                except Exception:
                    target_epoch = None
            else:
                target_epoch = None
            event_bar_html, event_countdown_script = _render_event_bar(
                rank, rank_total, run_ends_at, last_confirmed_at)
            dq_html = ('<div class="dq-banner" role="alert">DISQUALIFIED — '
                       'your score is excluded from the leaderboard; you may '
                       'keep working until your clock ends.</div>'
                       if disqualified else "")
            split = [
                f"{html.escape(str(points))} pts {label}"
                for label, enabled, points in (
                    ("hardening", board.has_hardening, board.hardening_points),
                    ("forensics", board.forensics, board.forensics_points),
                    ("service uptime", board.services, board.service_points),
                ) if enabled and points is not None
            ]
            split_html = ('<div class="total-split">' + " &middot; ".join(split)
                          + '</div>' if split else "")
            body_main = f"""
{delta_html}
{dq_html}
{event_bar_html}
<div class="score-header">
  <div>
    <div class="total">Total: {html.escape(str(score.total))}<span class="total-suffix"> pts</span></div>
    {split_html}
  </div>
  {rank_countdown_block}
</div>
{stamp_html}
{_render_ranked_detail(board, config_html, uptime_html)}
"""
            body_suffix_html = (
                rank_countdown_script + event_countdown_script
                + (tabs_script() if config_html and uptime_html else "")
            )

    body_html = f"""{masthead}
{sub_html}
{body_main}"""
    head_extra = f"""<!-- Display cadence only, never a scoring input: the browser reloads this
     static page every {REFRESH_SECONDS} seconds so it looks "live". -->
<meta http-equiv="refresh" content="{REFRESH_SECONDS}">
"""
    return page_shell(
        f"HUITZILOPOCHTLI — {raw_title}",
        body_html,
        accent=accent_css_block,
        head_extra=head_extra,
        body_suffix=body_suffix_html if not awaiting_engine else "",
        wide=True,
    )
