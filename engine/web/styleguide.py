from engine.web.core import *  # noqa: F401,F403
from engine.web import core as _core
from engine.web.core import __all__ as _all
globals().update({n: getattr(_core, n) for n in _all})
from engine.web.public import _board_table, _stepper  # noqa


def styleguide_page() -> str:

    def swatches(theme: str) -> str:
        chips = "".join(
            f'<div class="fact"><span class="fact-label">{esc(name)}</span>'
            f'<span class="fact-value"><span class="swatch" '
            f'style="background:{esc(value)}"></span>'
            f'<code>{esc(value)}</code></span></div>'
            for name, value in _THEMES[theme].items())
        return f'<div class="facts">{chips}</div>'

    sample_rows = [
        {"rank": 1, "name": "Blue 07", "status": "running", "total": 556,
         "hardening_points": 210, "service_points": 346, "remaining_s": 7199,
         "services": [{"display": "Web", "state": "UP"},
                      {"display": "SSH", "state": "UP"},
                      {"display": "DB", "state": "DOWN"}]},
        {"rank": 2, "name": "Blue 04", "status": "finished", "total": 554,
         "hardening_points": 210, "service_points": 344, "remaining_s": 0,
         "services": [{"display": "Web", "state": "UP"},
                      {"display": "SSH", "state": "UP"},
                      {"display": "DB", "state": "UP"}]},
    ]
    history_services = [
        {"display": "Web", "state": "UP",
         "history": ["UP", "UP", "DOWN", "UP", "UP", "UP", "UP", "UP", "UP", "UP"]},
        {"display": "DB", "state": "DOWN", "history": ["UP", "DOWN", "DOWN"]},
    ]
    body = f"""{page_header("Styleguide", meta="Component system, tokens and patterns.", crumbs=crumbs(("Dashboard", "/admin"), ("Styleguide", "")))}

{card("Typography", '''<h1 class="demo-h1">Heading one (serif)</h1>
<h2>Heading two</h2>
<p>Body copy runs in the sans face at 16px. <a href="#">A link</a> takes the
readable accent; <span class="muted">muted text</span> and
<span class="small">small text</span> stay chrome-quiet.</p>
<p class="meta">.meta — the caption line under a page title</p>
<p class="help">.help — the whisper under a form field</p>''', meta="serif display · sans labels")}

{card("Buttons & menus", f'''<p class="actions">
<button class="btn" type="button">Default</button>
<button class="btn primary" type="button">Primary</button>
<button class="btn danger" type="button">Danger</button>
<button class="btn ghost" type="button">Ghost</button>
<button class="btn sm" type="button">Small</button>
<button class="btn copied" type="button">Copied</button>
<button class="icon-btn" type="button" aria-label="Theme toggle demo" title="Theme toggle demo"><svg class="ic-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"></circle><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"></path></svg><svg class="ic-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"></path></svg></button></p>
<div class="menu-wrap"><button type="button" class="btn" data-menu-btn aria-haspopup="true" aria-expanded="false">Actions <span aria-hidden="true">▾</span></button>
<div class="menu" hidden><form class="inline" data-confirm="Styleguide demo — this form goes nowhere."><button class="btn" type="submit">Row action</button></form>
<span class="act-sep" aria-hidden="true"></span>
<form class="inline" data-confirm="Styleguide demo — this form goes nowhere."><button class="btn danger" type="submit">Destructive</button></form></div></div>''', meta="one 32px height · fill carries importance")}

{card("Navigation & progress", f'''<div class="stack">
{crumbs(("Dashboard", "/admin"), ("Friday Night Ranked", "/admin"), ("Teams", ""))}
{tabs([("overview", "Overview", "#"), ("teams", "Teams (12)", "#"), ("boxes", "Boxes & pool", "#"), ("settings", "Settings", "#")], "teams")}
{_stepper(2)}
</div>''', meta="breadcrumbs · sub-tabs · stepper")}

{stats(stat("Live", 2, "across 2 pools"), stat("Teams", "24 / 32", "joins open"), stat("Pool ready", meter(18, 24) + " 18/24"), stat("Run length", "2h"))}

{card("Callouts & empty states", f'''<div class="stack">
{callout("info", "Neutral informational note for normal states.")}
{callout("ok", "The box is joined — the run is live.")}
{callout("warn", "3 boxes in the folder cannot start until their pool is configured.", details="<ul><li><strong>Box A</strong>: missing template_vm_id</li></ul>", summary="Show why")}
{callout("error", "We couldn't prepare your VM.")}
{empty_state("No competitions yet", "Create a draft, pick its boxes, then start it when teams are ready.", button("New competition", kind="primary", href="#"))}
</div>''')}

{card("Forms & fieldsets", '''<form class="stack"><fieldset><legend>Basics</legend>
<div class="form-grid form-lead">
<label>Name<input name="sg-name" type="text" placeholder="Friday Night Ranked"></label>
<label>Scenario<select><option>Broadneck Post</option></select>
<span class="help">.help — one line of context under a field.</span></label>
</div></fieldset>
<fieldset><legend>Lineup & rules</legend>
<div class="opt-list">
<label class="opt"><input type="checkbox" checked><span class="t"><span class="n">Broadneck Post</span><span class="help">Linux hardening</span></span></label>
<label class="opt off"><input type="checkbox" disabled><span class="t"><span class="n">Acme Underpressure</span><span class="help">Pool not configured</span></span></label>
</div>
<div class="form-grid form-cols">
<label>Number<input type="number" value="32"></label>
<label>Color<input type="color" value="#5f4a38"></label>
<label>Text<input type="text"></label>
</div>
<label class="check"><input type="checkbox" checked><span class="txt">End automatically once joins are closed<span class="help">Releases the VM pool when every run ends.</span></span></label>
</fieldset>
<div class="form-foot"><button class="btn primary" type="button">Submit on a hairline</button></div></form>''', meta="grouped fieldsets · checkbox lineup")}

{card("Status & service uptime", f'''<div class="stack">
<p class="row-actions">{comp_badge("live")}{comp_badge("draft")}{comp_badge("ended")}
{player_badge("invited")}{player_badge("running")}{player_badge("disqualified")}
{comp_status_tag("live")}</p>
<p class="row-actions">{_service_dots(sample_rows[0]["services"])}
{_service_dots([])}
<span class="fullflag">full</span>
<span class="fullnote">Competition is full</span></p>
{_service_history(history_services)}
</div>''', meta="dots carry the word in a tooltip")}

{card("Table & data displays", f'''<div class="stack">
{_board_table(sample_rows)}
<dl class="kv">
<dt>Last check-in</dt><dd>{esc(_rel_ts(0))}</dd>
<dt>Duration</dt><dd>{esc(_fmt_duration(5400))} runs</dd>
</dl>
<p class="actions"><span class="bigscore">556</span>
<span class="scoresplit"><span>hardening 210</span><span>services 346</span></span></p>
<div class="codebox"><code>H7X2-9KQA</code>{_copy_btn("H7X2-9KQA", "Copy code")}</div>
</div>''', meta="leaderboard & key-value")}

{card("Palette — dark roast (:root)", swatches("dark"))}
{card("Palette — cream (light)", swatches("light"))}"""
    return layout("Styleguide", body, admin=True, current="admin")
