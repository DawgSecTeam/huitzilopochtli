"""Server-rendered HTML for the public competition site and admin console.
Contract: every value interpolated into HTML is escaped here, and JavaScript
is progressive enhancement only -- every page works with scripts off."""
import datetime
import hashlib
import html
import json
import re
import time
from typing import Optional

from common.schema import SLA_HISTORY_MAX
from engine import build as engine_build
from engine import claims
from engine import competition
from engine.store import AuditRecord, CompetitionRecord, PlayerRecord

_ACCENT_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
DEFAULT_ACCENT = "#5f4a38"


def _rgba(hex_color: str, alpha: float) -> str:
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return f"rgba({r},{g},{b},{alpha})"


# Single source for every theme color: the CSS custom properties, the
# favicon and the accent-contrast anchors all read this table.
_THEMES = {
    "dark": {
        "bg": "#141413", "surface": "#1c1c1a", "surface-2": "#252523",
        "header": "#141413",
        "ink": "#eceae4", "ink-2": "#d3d0c8", "muted": "#a39f96",
        "faint": "#918d84",
        "line": "#2e2d2a", "line-2": "#4a4843",
        "accent": "#c99a62", "on-accent": "#141413",
        "ok": "#7fae7a", "warn": "#c9973f", "danger": "#d96f66",
        "display-bg": "#0e0e0d",
    },
    "light": {
        "bg": "#f7f1e3", "surface": "#efe8d8", "surface-2": "#e6dcc6",
        "header": "#f7f1e3",
        "ink": "#262019", "ink-2": "#50473a", "muted": "#5f5749",
        "faint": "#655c4d",
        "line": "#ddd2ba", "line-2": "#8d7f66",
        "accent": "#5f4a38", "on-accent": "#f7f1e3",
        "ok": "#3a6a41", "warn": "#7c5717", "danger": "#a03a30",
        "display-bg": "#0e0e0d",
    },
}
_SEMANTIC_BG = {
    "dark": {"ok": _rgba("#7fae7a", .14), "warn": _rgba("#c9973f", .14),
             "danger": _rgba("#c9584f", .13)},
    "light": {"ok": _rgba("#4a7c50", .11), "warn": _rgba("#9a6d1f", .11),
              "danger": _rgba("#a03a30", .08)},
}


def _theme_css() -> str:
    def decls(theme: str) -> str:
        d = [f"color-scheme:{theme}"]
        d += [f"--{name}:{value}" for name, value in _THEMES[theme].items()]
        d += [f"--{name}-bg:{value}" for name, value in _SEMANTIC_BG[theme].items()]
        return ";".join(d)
    dark, light = decls("dark"), decls("light")
    return "\n".join([
        f":root{{{dark}}}",
        f"@media (prefers-color-scheme: light){{:root{{{light}}}}}",
        f"html[data-theme=light]{{{light}}}",
        f"html[data-theme=dark]{{{dark}}}",
    ])


_FAVICON = ("data:image/svg+xml,"
            "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
            f"%3Crect width='32' height='32' fill='{_THEMES['dark']['bg'].replace('#', '%23')}'/%3E"
            "%3Cpath d='M7 6h5v8h8V6h5v20h-5v-8h-8v8H7z' "
            f"fill='{_THEMES['dark']['accent'].replace('#', '%23')}'/%3E"
            "%3C/svg%3E")


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def sanitize_accent(value) -> str:
    """Clamp an admin-supplied accent to a valid #rrggbb or the default."""
    return value if isinstance(value, str) and _ACCENT_RE.match(value) else DEFAULT_ACCENT


def _accent(comp: Optional[CompetitionRecord]) -> str:
    if comp and comp.theme_json:
        try:
            theme = json.loads(comp.theme_json) or {}
            return sanitize_accent(theme.get("accent"))
        except (ValueError, TypeError):
            pass
    return DEFAULT_ACCENT


def _mix(hex_a: str, hex_b: str, t: float) -> str:
    a = [int(hex_a[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(hex_b[i:i + 2], 16) for i in (1, 3, 5)]
    mixed = [round(x * (1 - t) + y * t) for x, y in zip(a, b)]
    return "#%02x%02x%02x" % tuple(mixed)


def _rel_lum(hex_color: str) -> float:
    def channel(v):
        v /= 255.0
        return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def _contrast_ratio(fg: str, bg: str) -> float:
    hi, lo = sorted((_rel_lum(fg), _rel_lum(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _on_accent(accent_hex: str) -> str:
    """Readable text color on top of the accent (WCAG-ish relative luminance)."""
    return "#1f2328" if _rel_lum(accent_hex) > 0.45 else "#ffffff"


_CANVAS = {t: _THEMES[t]["surface-2"] for t in _THEMES}
_INK_ANCHOR = {t: _THEMES[t]["ink"] for t in _THEMES}


def _readable_text(accent: str, theme: str, target: float = 4.5) -> str:
    """The accent as *text* on a theme's surfaces: blend toward the theme's ink
    until the pair clears 4.5:1, passing contrasts through untouched."""
    bg, anchor = _CANVAS[theme], _INK_ANCHOR[theme]
    if _contrast_ratio(accent, bg) >= target:
        return accent
    for i in range(1, 41):
        candidate = _mix(accent, anchor, i / 40)
        if _contrast_ratio(candidate, bg) >= target:
            return candidate
    return anchor




def _fmt_ts(ts) -> str:
    if not ts:
        return "–"
    dt = datetime.datetime.fromtimestamp(float(ts))
    return f"{dt.strftime('%Y-%m-%d %H:%M')} {dt.astimezone().tzname() or ''}".strip()


def _fmt_countdown(seconds) -> str:
    """h:mm:ss (or m:ss under an hour) -- never the ambiguous 119:59 form."""
    s = max(0, int(seconds))
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h}:{m:02d}:{sec:02d}" if h else f"{m}:{sec:02d}"


def _fmt_duration(seconds) -> str:
    s = int(seconds)
    h, rem = divmod(s, 3600)
    m, _ = divmod(rem, 60)
    if h and m:
        return f"{h}h {m}m"
    if h:
        return f"{h}h"
    return f"{m} min"


def _fmt_short_ts(ts) -> str:
    if not ts:
        return "–"
    dt = datetime.datetime.fromtimestamp(float(ts))
    now = datetime.datetime.now()
    if dt.date() == now.date():
        return dt.strftime("%H:%M")
    return dt.strftime("%m-%d %H:%M")


def _fmt_dt_input(ts) -> str:
    """Value for a datetime-local input (server-local wall clock)."""
    return datetime.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%dT%H:%M")


def _countdown_span(seconds: int, title: str = "") -> str:
    """A ticking countdown: server-rendered value + client-side JS tick."""
    seconds = max(0, int(seconds))
    title_attr = f' title="{esc(title)}"' if title else ""
    final = "0:00:00" if seconds >= 3600 else "0:00"
    return (f'<span class="cd" role="timer" data-remaining="{seconds}" '
            f'data-final="{final}"{title_attr}>'
            f'{esc(_fmt_countdown(seconds))}</span>')


def _scheduled_end_of(comp) -> Optional[float]:
    """The competition's scheduled end, from a record or a public payload."""
    if isinstance(comp, dict):
        value = comp.get("scheduled_end_at")
    else:
        value = getattr(comp, "scheduled_end_at", None)
    return float(value) if value else None


def _scheduled_end_line(comp, now: Optional[float] = None) -> str:
    now = time.time() if now is None else now
    scheduled = _scheduled_end_of(comp)
    status = comp.get("status") if isinstance(comp, dict) else comp.status
    if not scheduled or status != "live":
        return ""
    title = f"Scheduled end: {_fmt_ts(scheduled)}"
    return (f' · <span title="{esc(title)}">ends in '
            f'{_countdown_span(scheduled - now)}</span>')


def _competition_ends_line(comp, now: Optional[float] = None) -> str:
    now = time.time() if now is None else now
    scheduled = _scheduled_end_of(comp)
    status = comp.get("status") if isinstance(comp, dict) else comp.status
    if not scheduled or status != "live":
        return ""
    return (f'ends in {_countdown_span(scheduled - now)} '
            f'<span class="muted small">({_fmt_ts(scheduled)})</span>')


def _rel_ts(ts, now: Optional[float] = None) -> str:
    if not ts:
        return "–"
    now = time.time() if now is None else now
    age = max(0.0, now - float(ts))
    if age < 10:
        return "just now"
    if age < 60:
        return f"{int(age)}s ago"
    if age < 3600:
        return f"{int(age // 60)}m ago"
    if age < 86400:
        return f"{int(age // 3600)}h ago"
    return f"{int(age // 86400)}d ago"



_COMP_STATUS = {"live": ("Live", "ok"), "draft": ("Draft", "warn"), "ended": ("Ended", "muted")}
_PLAYER_STATUS = {"invited": ("Invited", "muted"), "running": ("Running", "ok"),
                  "finished": ("Finished", "muted"), "disqualified": ("Disqualified", "danger")}


def _status_dot(status: str, table: dict, prefix: str) -> str:
    """One colored dot with the status word in the hover/focus tooltip: a
    <span>, not a <button>, because the dot is a read-only indicator."""
    label, cls = table.get(status, ((status or "?").title(), "muted"))
    return (f'<span class="sdot {cls}" tabindex="0" role="img" '
            f'data-tip="{esc(label)}" '
            f'aria-label="{prefix} status: {esc(label)}"></span>')


def comp_badge(status: str) -> str:
    return _status_dot(status, _COMP_STATUS, "Competition")


def comp_status_label(status: str) -> str:
    return _COMP_STATUS.get(status, ((status or "?").title(), "muted"))[0]


def comp_status_tag(status: str) -> str:
    label, cls = _COMP_STATUS.get(status, ((status or "?").title(), "muted"))
    return (f'<span class="stwdot {cls}"><span class="sdot {cls}" aria-hidden="true"></span>'
            f'<span class="word">{esc(label)}</span></span>')


def player_badge(status: str) -> str:
    if status == "finished":
        return ""
    return _status_dot(status, _PLAYER_STATUS, "Player")


def _service_dots(services: list) -> str:
    """One colored dot per service; never color alone (name+state in the
    tooltip)."""
    svc = services or []
    if not svc:
        return '<span class="muted">–</span>'
    dots = "".join(
        f'<i class="dot {"up" if s.get("state") == "UP" else "down" if s.get("state") == "DOWN" else "pending"}"'
        f' title="{esc(s.get("display"))}: {esc(s.get("state"))}" aria-hidden="true"></i>'
        for s in svc
    )
    up = sum(1 for s in svc if s.get("state") == "UP")
    return (f'<span class="svcs">{dots}'
            f'<span class="lbl">{up}/{len(svc)} up</span></span>')


_SERVICE_TICKS = SLA_HISTORY_MAX


def _service_history(services: list) -> str:
    """Per-service name + the last 10 up/down ticks, oldest -> newest; missing
    observations render as hollow slots rather than being invented."""
    svc = services or []
    if not svc:
        return '<p class="empty">No scored services in this competition.</p>'
    rows = []
    for service in svc:
        name = service.get("display") or service.get("id") or "Service"
        history = [str(item).upper() for item in (service.get("history") or [])
                   if str(item).upper() in ("UP", "DOWN")][-_SERVICE_TICKS:]
        padded = [None] * (_SERVICE_TICKS - len(history)) + history
        ticks = []
        for index, state in enumerate(padded, start=1):
            if state is None:
                cls, desc = "void", "no tick yet"
            else:
                cls, desc = state.lower(), state.lower()
            ticks.append(
                f'<span class="tick {cls}" title="Tick {index}: {esc(desc)}"'
                f' aria-hidden="true"></span>')
        spoken = ", ".join(state.lower() if state else "no tick"
                           for state in padded)
        current = service.get("state", "PENDING")
        state_cls = "up" if current == "UP" else "down" if current == "DOWN" else ""
        rows.append(
            f'<div class="svc-history-row">'
            f'<span class="svc-history-name">{esc(name)}</span>'
            f'<span class="ticks" role="img" aria-label="{esc(name)}, '
            f'last {_SERVICE_TICKS} ticks: {esc(spoken)}">{"".join(ticks)}</span>'
            f'<span class="svc-history-state{(" " + state_cls) if state_cls else ""}">'
            f'{esc(current)}</span></div>')
    return '<div class="svc-history">' + "".join(rows) + "</div>"


def _ungraded_note(row: dict) -> str:
    """How many checks the agent could not grade, when not zero: a box missing
    required software must not read as a healthy low-scoring run."""
    try:
        count = int(row.get("ungraded_count") or 0)
    except (TypeError, ValueError):
        count = 0
    if count <= 0:
        return ""
    noun = "check" if count == 1 else "checks"
    return (f'<span class="ungraded">{esc(count)} {noun} ungraded: '
            'required software missing</span>')


def _score_parts(row: dict, scoring: Optional[list] = None) -> list:
    parts = []
    for label, key in (("hardening", "hardening_points"),
                       ("forensics", "forensics_points"),
                       ("services", "service_points")):
        points = row.get(key, 0)
        if points or (label in scoring if scoring is not None else label != "forensics"):
            parts.append(f"{label} {esc(points)}")
    return parts


def _score_cell(row: dict, scoring: Optional[list] = None) -> str:
    parts = _score_parts(row, scoring)
    split = f'<span class="muted small">{" · ".join(parts)}</span>' if parts else ""
    return (f'<div class="score-cell"><span class="score">{esc(row.get("total", 0))}</span>'
            f'{split}{_ungraded_note(row)}</div>')


def _time_cell(row: dict) -> str:
    if row.get("status") == "running" and row.get("remaining_s", 0) > 0:
        return _countdown_span(int(row["remaining_s"]))
    return '<span class="muted">⋅</span>'


def _copy_btn(value: str, label: str, *, control_id: str = "") -> str:
    ident = f' id="{esc(control_id)}"' if control_id else ""
    return (f'<button type="button" class="btn" data-copy="{esc(value)}"{ident}>'
            f'<span>{esc(label)}</span></button>')



THEME_INIT = (
    "(function(){try{var d=document.documentElement;"
    "var cur=d.getAttribute('data-theme');"
    "if(cur==='light'||cur==='dark'){var m0=document.querySelector("
    "'meta[name=theme-color]');if(m0)m0.setAttribute('content',"
    f"cur==='light'?'{_THEMES['light']['bg']}':'{_THEMES['dark']['bg']}');return;}}"
    "var t=localStorage.getItem('huitz-theme');"
    "if(t!=='light'&&t!=='dark'){t=(window.matchMedia&&"
    "matchMedia('(prefers-color-scheme: light)').matches)?'light':'dark';}"
    "d.setAttribute('data-theme',t);"
    "var m=document.querySelector('meta[name=theme-color]');"
    f"if(m)m.setAttribute('content',t==='light'?'{_THEMES['light']['bg']}':'{_THEMES['dark']['bg']}');}}"
    "catch(e){d.setAttribute('data-theme','light');}})();"
)

_THEME_TOGGLE = (
    '<button id="theme-toggle" class="icon-btn" type="button"'
    ' aria-label="Toggle dark or light theme" aria-pressed="false" title="Toggle theme">'
    '<svg class="ic-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"'
    ' stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"></circle>'
    '<path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2'
    'M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"></path></svg>'
    '<svg class="ic-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"'
    ' stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"></path></svg>'
    '</button>'
)


def layout(title: str, body: str, *, comp: Optional[CompetitionRecord] = None,
           admin: bool = False, refresh: Optional[int] = None,
           body_class: str = "", accent: Optional[str] = None,
           chrome: bool = True, current: str = "") -> str:
    accent_hex = sanitize_accent(accent or _accent(comp))
    dk = _readable_text(accent_hex, "dark")
    lt = _readable_text(accent_hex, "light")
    accent_vars = (f"--accent:{esc(accent_hex)};--on-accent:{esc(_on_accent(accent_hex))};"
                   f"--accent-dk:{dk};--accent-lt:{lt};"
                   f"--accent-fill-dk:{_rgba(dk, .16)};--accent-fill-lt:{_rgba(lt, .10)}")
    theme_attr = "" if chrome else ' data-theme="dark"'
    admin_console = admin and current in ("admin", "new", "audit", "styleguide")
    if admin_console:
        body_class = f"admin-ui {body_class}".strip()
    noscript = (f'<noscript><meta http-equiv="refresh" content="{int(refresh)}"></noscript>'
                if refresh else "")
    def _cur(key):
        return ' aria-current="page"' if current == key else ""
    logout = ('<form method="post" action="/admin/logout">'
              '<button type="submit">Log out</button></form>') if admin else ""
    header = ""
    skip = ""
    footer = ""
    if chrome:
        skip = '<a class="skip" href="#main">Skip to content</a>'
        if admin_console:
            links = (f'<a href="/admin"{_cur("admin")}>Dashboard</a>'
                     f'<a href="/admin/audit"{_cur("audit")}>Audit log</a>'
                     '<a href="/">Player site</a>')
        else:
            on_run = current == "run" and comp is not None
            home_url = f"/c/{esc(comp.slug)}/me" if on_run else "/"
            home_label = "My run" if on_run else "Competitions"
            links = (f'<a href="{home_url}"{_cur("run" if on_run else "home")}>{home_label}</a>'
                     f'<a href="/admin"{_cur("admin")}>Admin</a>')
        header = (
            '<header class="top"><div class="wrap">'
            '<a class="brand" href="/">Huitzilopochtli</a>'
            f'<nav aria-label="Primary">{links}{logout}{_THEME_TOGGLE}</nav>'
            '</div></header>'
        )
        if admin_console:
            footer = ('<footer class="foot"><div class="wrap">'
                      f'{_build_line()}'
                      f'<a class="muted small" href="/admin/styleguide"{_cur("styleguide")}>Styleguide</a>'
                      '</div></footer>')
    return f"""<!doctype html>
<html lang="en"{theme_attr}><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" id="theme-color" content="{_THEMES['dark']['bg']}">
<link rel="icon" href="{_FAVICON}">
<title>{esc(title)} · Huitzilopochtli</title>{noscript}
<script src="{static_url('theme-init.js')}"></script>
<link rel="stylesheet" href="{static_url('web.css')}">
</head><body class="{esc(body_class)}" style="{accent_vars}">
{skip}{header}<main class="wrap" id="main">{body}</main>{footer}
<script src="{static_url('web.js')}"></script>
</body></html>"""


def error_page(status: int, title: str, detail: str = "",
               back: Optional[str] = None, *, admin: bool = False) -> str:
    back_href = f' href="{esc(back or "/")}"' if back != "" else ""
    back_link = f'<a class="btn"{back_href}>Back</a>' if back != "" else ""
    body = f"""<section class="card narrow err-card">
<p class="err-code">{int(status)}</p>
<h1>{esc(title)}</h1>
{f'<p class="muted">{esc(detail)}</p>' if detail else ''}
{back_link}
</section>"""
    return layout(title, body, admin=admin, current="admin" if admin else "home")




def _page_head(title: str, back_href: str = "/admin") -> str:
    return (f'<section class="page-head"><h1>{esc(title)}</h1>'
            f'<a class="btn" href="{esc(back_href)}">Back</a></section>')


def _build_line() -> str:
    info = engine_build.build_info()
    if not info["commit"]:
        return ('<p class="muted small build">Engine build unknown: this checkout '
                'has no build_info.json (built dev checkout).</p>')
    short = esc(info["commit"][:7])
    built = ""
    if info["built_at"]:
        try:
            built = f" · built {esc(_fmt_ts(float(info['built_at'])))}"
        except (TypeError, ValueError):
            built = " · built " + esc(str(info["built_at"])[:16].replace("T", " "))
    src = f' ({esc(info["source"])})' if info["source"] else ""
    started = esc(_fmt_ts(engine_build.STARTED_AT))
    return f'<p class="muted small build" title="{esc(info["commit"])}">Engine build <code>{short}</code>{src}{built} · process started {started}</p>'


# ---- UI components -------------------------------------------------------
# Small pure functions returning escaped HTML. Pages compose these instead of
# hand-writing class soup; the CSS for each lives in static/components.css.


def button(label: str, *, kind: str = "default", href: str = "", type_: str = "submit",
           extra: str = "") -> str:
    cls = "btn" + ("" if kind == "default" else f" {esc(kind)}")
    if href:
        return f'<a class="{cls}" href="{esc(href)}"{extra}>{esc(label)}</a>'
    return f'<button class="{cls}" type="{esc(type_)}"{extra}>{esc(label)}</button>'


def page_header(title: str, *, meta: str = "", actions: str = "", badge: str = "",
                crumbs: str = "", title_html: str = "") -> str:
    """Title row: optional breadcrumb above, status badge beside the title,
    right-aligned actions. ``meta``/``actions``/``badge``/``crumbs`` are
    trusted HTML built by the caller."""
    return (f'<header class="ph">{crumbs}<div class="ph-row"><div class="ph-main">'
            f'<div class="title-line"><h1>{title_html or esc(title)}</h1>{badge}</div>'
            f'{f"<p class=meta>{meta}</p>" if meta else ""}</div>'
            f'{f"<div class=actions>{actions}</div>" if actions else ""}</div></header>')


def crumbs(*items) -> str:
    """items: (label, href) pairs; the last may have an empty href."""
    parts = [(f'<a href="{esc(h)}">{esc(l)}</a>' if h else f'<span>{esc(l)}</span>')
             for l, h in items]
    return f'<nav class="crumbs" aria-label="Breadcrumb">{" <i>/</i> ".join(parts)}</nav>'


def tabs(items, current: str) -> str:
    """items: (key, label, href); plain links so tabs work without scripts."""
    links = "".join(
        f'<a href="{esc(h)}"{" aria-current=page" if k == current else ""}>{esc(l)}</a>'
        for k, l, h in items)
    return f'<nav class="tabs" aria-label="Sections">{links}</nav>'


def stat(label: str, value, sub: str = "") -> str:
    return (f'<div class="stat"><div class="stat-label">{esc(label)}</div>'
            f'<div class="stat-value">{value}</div>'
            f'{f"<div class=stat-sub>{sub}</div>" if sub else ""}</div>')


def stats(*cells) -> str:
    return f'<div class="stats">{"".join(cells)}</div>'


def empty_state(title: str, text: str = "", action: str = "") -> str:
    return (f'<div class="empty-state"><h2>{esc(title)}</h2>'
            f'{f"<p>{esc(text)}</p>" if text else ""}{action}</div>')


def callout(kind: str, text: str, *, details: str = "", summary: str = "") -> str:
    """kind: info|ok|warn|error. Long ``details`` fold into <details>."""
    more = (f'<details><summary>{esc(summary or "Details")}</summary>{details}</details>'
            if details else "")
    role = ' role="alert"' if kind == "error" else ""
    return f'<div class="callout {esc(kind)}"{role}><p>{text}</p>{more}</div>'


def card(title: str, inner: str, *, meta: str = "", cls: str = "") -> str:
    head = (f'<div class="card-head"><h2>{esc(title)}</h2>'
            f'{f"<span class=meta>{meta}</span>" if meta else ""}</div>') if title else ""
    return f'<section class="card {esc(cls)}">{head}{inner}</section>'


def meter(done: int, total: int, label: str = "") -> str:
    pct = 0 if not total else max(0, min(100, int(100 * done / total)))
    return (f'<span class="meter" role="img" aria-label="{esc(label or f"{done} of {total}")}">'
            f'<i style="--pct:{pct}%"></i></span>')


def build_line() -> str:
    return _build_line()


import os as _os

_STATIC_DIR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "static")


def _read_static(name: str) -> str:
    with open(_os.path.join(_STATIC_DIR, name), encoding="utf-8") as fh:
        return fh.read()


CSS = _theme_css() + _read_static("web.css") + _read_static("components.css")
JS = _read_static("web.js")

_STATIC_BODIES = {"theme-init.js": THEME_INIT, "web.css": CSS, "web.js": JS}


def _h(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:10]


def static_url(logical: str) -> str:
    """Cache-busting URL for a static asset, e.g. static_url('web.css')."""
    return f"/static/{logical}.{_h(_STATIC_BODIES[logical])}"


def static_asset(path: str):
    name = path.rsplit("/", 1)[-1]
    logical = name.rpartition(".")[0]
    if logical in _STATIC_BODIES:
        ctype = "text/css" if logical.endswith(".css") else "application/javascript"
        return ctype, _STATIC_BODIES[logical]
    return None



_FRAG_DIV = re.compile(r"<(/?)div\b[^>]*>", re.IGNORECASE)


def extract_fragment(page_html: str, frag_id: str):
    """The outer HTML of the ``<div id="frag_id">`` poll node, or None. The scan
    is a balanced ``<div>`` count over our own generated markup."""
    m = re.search(r'<div\s+id="%s"[^>]*>' % re.escape(frag_id), page_html)
    if not m:
        return None
    depth = 1
    for tag in _FRAG_DIV.finditer(page_html, m.end()):
        if tag.group(1):
            depth -= 1
            if depth == 0:
                return page_html[m.start():tag.end()]
        else:
            depth += 1
    return None



__all__ = [n for n in dict(globals()) if not n.startswith("__")]
