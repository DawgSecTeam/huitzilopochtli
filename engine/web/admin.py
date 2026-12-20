from engine.web.core import *  # noqa: F401,F403
from engine.web import core as _core
from engine.web.core import __all__ as _all
globals().update({n: getattr(_core, n) for n in _all})
from engine.web.public import _players_joined, _board_table  # noqa


def login_page(error: str = "", csrf: str = "") -> str:
    # csrf is a pre-session token (cookie-paired by the server): it defends
    # against login-CSRF even though no session exists yet.
    csrf_input = (f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                  if csrf else "")
    # "Sign in to continue" is the normal state, not a failure: only a real
    # refusal gets the red treatment.
    neutral = error.strip().rstrip(".") == "Sign in to continue"
    note = ""
    if error:
        note = callout("info" if neutral else "error", esc(error))
    body = f"""<section class="login-page stack">
<header><h1>Admin sign-in</h1>
<p class="meta">Sign in to manage competitions and VM pools.</p></header>
{note}
<form method="post" action="/admin/login" class="stack">
{csrf_input}
<label>Username<input name="username" autocomplete="username" autofocus required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button class="btn primary" type="submit">Sign in</button>
</form></section>"""
    return layout("Admin login", body, admin=False, body_class="login-body")


def _render_network_access_banner(network_access: Optional[dict]) -> str:
    """Compact Proxmox/portal team-network access indicator on the admin dashboard."""
    if not network_access:
        return ""
    status = network_access.get("status") or "unconfigured"
    token_id = network_access.get("token_id")
    zone = network_access.get("zone")
    nic = network_access.get("nic") or "net1"
    err = network_access.get("error") or ""
    perms = network_access.get("permissions") or {}
    missing = network_access.get("missing_permissions") or []

    if status == "portal_ready":
        return callout(
            "ok",
            "<strong>Team Proxmox networks:</strong> Ready via workshop portal API.",
        )
    if status == "ready":
        z_txt = f"zone <code>{esc(zone)}</code>" if zone else "SDN"
        t_txt = f"key <code>{esc(token_id)}</code>" if token_id else "Proxmox API"
        return callout(
            "ok",
            f"<strong>Team Proxmox networks:</strong> Ready via Proxmox API "
            f"({t_txt}, {z_txt}, NIC <code>{esc(nic)}</code>).",
        )
    if status == "missing_permissions":
        t_txt = f" <code>{esc(token_id)}</code>" if token_id else ""
        miss_txt = ", ".join(f"<code>{esc(p)}</code>" for p in missing)
        rows = "".join(
            f'<li><code>{esc(p)}</code>: '
            f'{"granted" if ok else "<strong>missing</strong>"}</li>'
            for p, ok in perms.items()
        )
        details = f'<ul class="muted">{rows}</ul>' if rows else ""
        return callout(
            "warn",
            f"<strong>Team Proxmox networks:</strong> Proxmox API key{t_txt} "
            f"does not have access &mdash; missing {miss_txt}.",
            details=details,
            summary="Show checked privileges",
        )
    if status in ("auth_failed", "zone_missing", "unreachable", "misconfigured"):
        return callout(
            "warn",
            f"<strong>Team Proxmox networks:</strong> {esc(err or status)}",
        )
    return callout(
        "info",
        "<strong>Team Proxmox networks:</strong> Not configured "
        "(workshop portal does not advertise team-network support and no "
        "Proxmox API key is set on the engine).",
    )


def _network_access_inline_hint(network_access: Optional[dict]) -> str:
    if not network_access:
        return "Dynamically creates an isolated Proxmox network for each team."
    status = network_access.get("status") or "unconfigured"
    if status == "portal_ready":
        return "Dynamically creates an isolated Proxmox network per team (ready via workshop portal)."
    if status == "ready":
        zone = network_access.get("zone") or ""
        nic = network_access.get("nic") or "net1"
        return (f"Dynamically creates an isolated Proxmox SDN VNet per team "
                f"(ready via Proxmox API · zone {zone} · {nic}).")
    if status == "missing_permissions":
        miss = ", ".join(network_access.get("missing_permissions") or [])
        return f"Warning: Proxmox API key lacks required access (missing {miss})."
    if network_access.get("error"):
        return f"Warning: {network_access['error']}"
    return ("Not configured yet: portal does not advertise support and no "
            "engine Proxmox API credentials are set.")


def admin_dashboard_page(comps: list, players_by_comp: dict,
                         csrf: str, msg: str = "",
                         pool_warn: Optional[dict] = None,
                         pool_counts: Optional[dict] = None,
                         network_access: Optional[dict] = None) -> str:
    pool_warn = pool_warn or {}
    pool_counts = pool_counts or {}

    def row(c) -> str:
        n = players_by_comp.get(c.id, 0)
        warn = pool_warn.get(c.id)
        warn_line = (f'<div class="fullflag">{esc(warn)}</div>' if warn else "")
        if c.paused_at is not None:
            warn_line += '<div class="fullflag">Paused</div>'
        counts = pool_counts.get(c.workshop_pool_code) \
            if c.workshop_pool_code else None
        pool_cell = (f'<span class="admin-table-meter">{meter(counts["available"], counts["total"])} '
                     f'<span>{esc(counts["available"])}/{esc(counts["total"])}</span></span>'
                     if counts else '<span class="muted">–</span>')
        schedule_note = ""
        if c.status in ("draft", "live") and c.scheduled_end_at:
            schedule_note = (f'<span class="muted small">Ends '
                             f'{esc(_fmt_short_ts(c.scheduled_end_at))}</span>')
        elif c.status == "ended" and c.ended_at:
            schedule_note = (f'<span class="muted small">Ended '
                             f'{esc(_fmt_short_ts(c.ended_at))}</span>')
        join_note = ""
        if c.status == "live":
            if not c.join_open:
                join_note = '<span class="muted small">Joins closed</span>'
            elif c.max_players and c.max_players > 0 and n >= c.max_players:
                join_note = '<span class="fullflag">Full</span>'
        players_cell = (f'{esc(n)}/{esc(c.max_players)}'
                        if c.max_players and c.max_players > 0 else f'{esc(n)}')
        remove_btn = ""
        if c.status == "ended":
            remove_btn = ('<span class="act-sep" aria-hidden="true"></span>'
                          f'<form method="post" action="/admin/api/competitions/'
                          f'{esc(c.id)}/delete" '
                          f'data-confirm="Remove this competition and its player '
                          f'records? This cannot be undone.">'
                          f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                          f'<button class="btn danger sm">Remove</button></form>')
        vis = ('Show leaderboard' if c.leaderboard_hidden else 'Hide leaderboard')
        more_menu = (
            '<div class="menu-wrap">'
            '<button type="button" class="btn sm ghost" data-menu-btn '
            f'aria-haspopup="true" aria-expanded="false" aria-label="Actions for {esc(c.name)}">'
            'Actions <span aria-hidden="true">▾</span></button>'
            '<div class="menu" hidden>'
            f'<a class="btn sm ghost" href="/c/{esc(c.slug)}">Player view</a>'
            f'<form method="post" action="/admin/api/competitions/{esc(c.id)}/leaderboard-visibility">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="hidden" value="{0 if c.leaderboard_hidden else 1}">'
            f'<button class="btn sm ghost" type="submit">{vis}</button></form>'
            f'{remove_btn}</div></div>'
        )
        return f"""<tr data-href="/admin/competitions/{esc(c.id)}"><td class="name admin-identity" data-th=""><a href="/admin/competitions/{esc(c.id)}">{esc(c.name)}</a><div class="muted small">{esc(c.scenario_name)}</div>{warn_line}</td>
<td class="num r" data-th="Teams"><div class="admin-cell-stack">{players_cell}{join_note}</div></td>
<td class="num r" data-th="Pool ready">{pool_cell}</td>
<td data-th="Timing"><div class="admin-cell-stack">{esc(_fmt_duration(c.duration_s))} per team{schedule_note}</div></td>
<td class="r" data-th="">{more_menu}</td></tr>"""

    def group(title: str, items: list) -> str:
        if not items:
            return ""
        return ('<section class="admin-list">'
                f'<div class="card-head"><h2>{title}</h2><span class="admin-count">{len(items)}</span></div>'
                '<div class="table-wrap"><table><thead><tr>'
                '<th scope="col">Name</th><th class="r" scope="col">Teams</th>'
                '<th class="r" scope="col">Pool ready</th><th scope="col">Timing</th>'
                '<th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>'
                f'<tbody>{"".join(row(c) for c in items)}</tbody></table></div></section>')

    live = [c for c in comps if c.status == "live"]
    drafts = [c for c in comps if c.status == "draft"]
    ended = [c for c in comps if c.status not in ("live", "draft")]
    new_btn = button("New competition", kind="primary", href="/admin/competitions/new")
    if comps:
        inner = (group("Live competitions", live) +
                 group("Draft competitions", drafts) +
                 group("Ended competitions", ended))
    else:
        inner = empty_state("No competitions yet",
                            "Create a draft, pick its boxes, then start it when teams are ready.")
    body = f"""{page_header("Admin console", actions=new_btn)}
{callout("ok", esc(msg)) if msg else ""}
{_render_network_access_banner(network_access)}
<div id="dash" class="admin-stack" data-poll="30000" data-live="score">{inner}</div>"""
    return layout("Admin", body, admin=True, current="admin")


def _audit_detail_cell(details_json) -> str:
    """Keep audit rows short with the complete payload available on demand."""
    if not details_json:
        return '<span class="muted">–</span>'
    try:
        parsed = json.loads(details_json)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict) and parsed:
        pairs = []
        for key in sorted(parsed):
            value = parsed[key]
            text = (value if isinstance(value, str)
                    else json.dumps(value, sort_keys=True))
            pairs.append(f"{key} {text}")
        shown = " · ".join(pairs)
    else:
        shown = details_json
    if len(shown) <= 72 and "\n" not in shown:
        return f'<span class="small" title="{esc(details_json)}">{esc(shown)}</span>'
    full = json.dumps(parsed, indent=2, sort_keys=True) if parsed is not None else details_json
    preview = " ".join(shown.split())[:72].rstrip()
    return (f'<details class="audit-detail"><summary>{esc(preview)}…</summary>'
            f'<pre><code>{esc(full)}</code></pre></details>')


def _audit_action(action: str) -> str:
    return f'<strong><code>{esc(action).replace(".", ".<wbr>")}</code></strong>'


def admin_audit_page(rows: list, comps: list, *, competition_id: str = "",
                     limit: int = 200, limit_max: int = 1000,
                     scan: Optional[int] = None, unknown_filter: str = "",
                     player_names: Optional[dict] = None) -> str:
    player_names = player_names or {}
    by_id = {c.id: c for c in comps}
    opts = ['<option value="">All competitions</option>']
    for c in comps:
        selected = " selected" if c.id == competition_id else ""
        opts.append(f'<option value="{esc(c.slug)}"{selected}>{esc(c.name)}</option>')
    out = []
    for r in rows:
        comp = by_id.get(r.competition_id)
        if comp is not None:
            target = (f'<a href="/admin/competitions/{esc(comp.id)}">'
                      f'{esc(comp.name)}</a>'
                      f'<div class="muted small">/c/{esc(comp.slug)}</div>')
        elif r.competition_id:
            target = f'<span class="small">{esc(r.competition_id)}</span>'
        else:
            target = '<span class="muted">–</span>'
        if r.player_id:
            target += (f'<div class="muted small">player '
                       f'{esc(player_names.get(r.player_id) or r.player_id)}</div>')
        actor = esc(r.actor)
        if r.remote_addr:
            actor += f'<div class="muted small">{esc(r.remote_addr)}</div>'
        out.append(f"""<tr><td class="admin-identity" data-th="">{_audit_action(r.action)}</td>
<td class="num" data-th="Time">{esc(_fmt_ts(r.ts))}</td><td data-th="Competition">{target}</td><td data-th="Actor">{actor}</td>
<td data-th="Detail">{_audit_detail_cell(r.details_json)}</td></tr>""")
    empty = ("No matching audit entries." if competition_id or unknown_filter
             else "Nothing logged yet.")
    meta = "Newest first &middot; times are engine-local"
    if scan is not None:
        meta += f" &middot; filter searched the newest {esc(scan)} entries"
    reset = (button("Reset filters", kind="ghost", href="/admin/audit")
             if competition_id or unknown_filter else "")
    filters = f"""<form method="get" action="/admin/audit" class="filter-form admin-filter">
<label class="audit-filter-competition small">Competition<select name="competition">{"".join(opts)}</select></label>
<label class="small">Rows<input class="input-md" name="limit" type="number" min="1" max="{esc(limit_max)}" value="{esc(limit)}"></label>
<div class="row-actions"><button class="btn primary" type="submit">Apply filters</button>{reset}</div></form>"""
    body = f"""{page_header("Audit log", meta=meta, crumbs=crumbs(("Dashboard", "/admin"), ("Audit log", "")))}
{filters}
{callout("warn", f'No competition matches <code>{esc(unknown_filter)}</code>.') if unknown_filter else ''}
<section class="admin-list" aria-label="Audit entries">
<div class="table-wrap"><table class="audit-table"><thead><tr><th scope="col">Action</th><th scope="col">Time (local)</th><th scope="col">Competition</th><th scope="col">Actor</th><th scope="col">Detail</th></tr></thead><tbody>{"".join(out) or f'<tr><td colspan="5" class="empty">{empty}</td></tr>'}</tbody></table></div></section>"""
    return layout("Audit log", body, admin=True, current="audit")


def admin_new_competition_page(scenarios: list, csrf: str, error: str = "",
                               values: Optional[dict] = None,
                               network_access: Optional[dict] = None) -> str:
    vals = values or {}
    selected_scens = set(vals.get("scenario") or [])
    opts, unusable = [], []
    for row in scenarios:
        name, version, _path = row[0], row[1], row[2]
        problem = row[3] if len(row) > 3 else None
        # The version stays in the value as invisible plumbing; it is never
        # rendered as a label.
        raw_val = f"{name}|{version}"
        val = f'{esc(name)}|{esc(version)}'
        checked = " checked" if raw_val in selected_scens else ""
        if problem:
            opts.append(f'<label class="opt off"><input type="checkbox" name="scenario" '
                        f'value="{val}" disabled><span class="t"><span class="n">{esc(name)}'
                        f'</span><span class="help">Pool not configured</span></span></label>')
            unusable.append(f'<li><strong>{esc(name)}</strong>: {esc(problem)}</li>')
        else:
            opts.append(f'<label class="opt"><input type="checkbox" name="scenario" '
                        f'value="{val}"{checked}><span class="t"><span class="n">{esc(name)}'
                        f'</span></span></label>')
    unusable_block = callout(
        "warn", f'{len(unusable)} box{"es" if len(unusable) != 1 else ""} in the folder '
        'cannot start a competition until their pool is configured.',
        details=f'<ul class="muted">{"".join(unusable)}</ul>',
        summary="Show why") if unusable else ""
    lineup = ("".join(opts) or '<p class="empty">No ranked scenarios found.</p>')
    name_val = esc(vals.get("name", ""))
    max_players_val = esc(vals.get("max_players", "32"))
    max_team_val = esc(vals.get("max_team_members", "10"))
    duration_val = esc(vals.get("duration_min", "120"))
    auto_end_checked = " checked" if vals.get("auto_end") in ("1", "on", "true", True) else ""
    sep_nets_checked = " checked" if vals.get("separate_team_networks") in ("1", "on", "true", True) else ""
    sep_nets_hint = esc(_network_access_inline_hint(network_access))
    accent_val = esc(sanitize_accent(vals.get("accent")) if vals.get("accent") else "#5f4a38")
    body = f"""<div class="form-page wide">
{page_header("New competition", crumbs=crumbs(("Dashboard", "/admin"), ("New competition", "")))}
{callout("error", esc(error)) if error else ""}
<form method="post" action="/admin/competitions/new" class="admin-stack new-competition-form">
<input type="hidden" name="csrf" value="{esc(csrf)}">
<div class="admin-config-grid">
<div class="admin-stack">
<label>Competition name<input name="name" required placeholder="Friday Night Ranked" autofocus value="{name_val}"></label>
<fieldset><legend>Box lineup</legend>
<span class="help" id="help-scenario">Choose at least one box. In a multi-box lineup, each team uses one join code and shares one clock across its boxes.</span>
<div class="opt-list" role="group" aria-describedby="help-scenario">{lineup}</div>
{unusable_block}
</fieldset>
</div>
<div class="admin-stack">
<fieldset><legend>Rules</legend>
<div class="form-grid">
<label>Max teams<input name="max_players" type="number" min="1" value="{max_players_val}"></label>
<label>Max members per team<input name="max_team_members" type="number" min="1" value="{max_team_val}" aria-describedby="help-max-members"><span class="help" id="help-max-members">Includes the captain.</span></label>
<label>Run duration (minutes)<input name="duration_min" type="number" min="1" value="{duration_val}"></label>
</div>
<label class="check"><input type="checkbox" name="auto_end" value="1"{auto_end_checked} aria-describedby="help-auto-end"><span class="txt">End when all runs finish<span class="help" id="help-auto-end">After joins close, release the pool when the final team finishes.</span></span></label>
<label class="check"><input type="checkbox" name="separate_team_networks" value="1"{sep_nets_checked} aria-describedby="help-team-nets"><span class="txt">Separate Proxmox network per team<span class="help" id="help-team-nets">{sep_nets_hint}</span></span></label>
</fieldset>
<fieldset><legend>Appearance</legend>
<label>Accent color<input name="accent" type="color" value="{accent_val}"></label>
</fieldset>
</div>
</div>
<div class="form-bar"><a class="btn ghost" href="/admin">Cancel</a><button class="btn primary" type="submit">Create draft</button></div>
</form></div>"""
    return layout("New competition", body, admin=True, current="new")


ADMIN_COMP_TABS = ("overview", "teams", "boxes", "settings", "activity")


def _pool_vm_state(vm: dict) -> str:
    if vm.get("expired"):
        return '<span class="tag ended">Expired</span>'
    if vm.get("claimed"):
        return '<span class="tag live">Claimed</span>'
    return '<span class="tag draft">Available</span>'


def _render_pool_overview(pool_details: Optional[dict]) -> str:
    """Live pool details rendered inside #warm so 10s polling refreshes counts and VMs."""
    if not pool_details:
        return ""
    entries = pool_details.get("entries") or []
    if not entries:
        return ""
    multi = len(entries) > 1
    blocks = []
    for entry in entries:
        s_name = entry.get("scenario_name") or ""
        code = entry.get("pool_code")
        name = entry.get("pool_name")
        owned = entry.get("owned", True)
        status = entry.get("status") or "unpinned"
        eff = entry.get("effective_spec") or {}
        has_override = bool(entry.get("has_override"))
        live_tpl = entry.get("live_template_vm_id")
        cfg_tpl = eff.get("template_vm_id")
        live_access = entry.get("live_access_method")
        cfg_access = eff.get("template_vm_access_method")
        avail = int(entry.get("available") or 0)
        tot = int(entry.get("total") or 0)
        in_use = int(entry.get("in_use") or 0)

        code_val = '<span class="muted">Not provisioned yet</span>'
        origin = ""
        if code:
            code_val = f'<code>{esc(code)}</code> {_copy_btn(code, "Copy")}'
            origin = ("Auto-provisioned" if owned else "External pool, kept on end")

        tpl_note = ""
        if live_tpl is not None:
            tpl_val = f'<span class="num">{esc(live_tpl)}</span>'
            if cfg_tpl is not None and cfg_tpl != live_tpl:
                tpl_note = f"Configured VMID {cfg_tpl}"
        elif cfg_tpl is not None:
            tpl_val = f'<span class="num">{esc(cfg_tpl)}</span>'
            tpl_note = "Configured"
        else:
            tpl_val = '<span class="muted">Not configured</span>'
        if has_override:
            tpl_note = f"{tpl_note} · Override active" if tpl_note else "Override active"

        access_shown = live_access or cfg_access
        access_val = (esc(str(access_shown).upper())
                      if access_shown else '<span class="muted">–</span>')

        ready_note = ""
        if status == "ok":
            ready_val = f'<strong class="num">{avail}/{tot}</strong> {meter(avail, tot)}'
            ready_note = f"{in_use} in use" if in_use else ""
        elif status == "stale":
            ready_val = '<span class="muted">Gone from portal</span>'
        elif status == "unavailable":
            ready_val = '<span class="muted">Portal unavailable</span>'
        else:
            ready_val = '<span class="muted">–</span>'

        warn_html = (callout("warn", esc(entry["template_mismatch"]))
                     if entry.get("template_mismatch") else "")

        vms = entry.get("vms") or []
        vms_html = ""
        if vms:
            vm_rows = "".join(
                f'<tr><td class="num" data-th="VMID"><code>{esc(v.get("vmid"))}</code></td>'
                f'<td data-th="Student ID"><code>{esc(v.get("student_id") or "–")}</code></td>'
                f'<td data-th="State">{_pool_vm_state(v)}</td></tr>'
                for v in vms
            )
            vms_html = (f'<details class="admin-disclosure" data-poll-details="{esc(s_name)}">'
                        f'<summary>Pool VMs ({len(vms)})</summary>'
                        '<div class="table-wrap pool-vms"><table><thead><tr>'
                        '<th scope="col">VMID</th><th scope="col">Student ID</th>'
                        '<th scope="col">State</th></tr></thead>'
                        f'<tbody>{vm_rows}</tbody></table></div></details>')

        heading = f'<h3>{esc(s_name)}</h3>' if multi else ""
        name_fact = _pool_fact("Pool name", f'<code>{esc(name)}</code>', wide=True) if name else ""
        blocks.append(
            f'<section class="pool-entry stack">{heading}'
            '<dl class="facts pool-facts">'
            f'{_pool_fact("Pool ready", ready_val, ready_note)}'
            f'{_pool_fact("Pool code", code_val, origin)}'
            f'{_pool_fact("Template VMID", tpl_val, tpl_note)}'
            f'{_pool_fact("Access method", access_val)}{name_fact}'
            '</dl>'
            f'{warn_html}{vms_html}</section>'
        )
    return card("Workshop pools", "".join(blocks))


def _pool_fact(label: str, value: str, note: str = "", *, wide: bool = False) -> str:
    help_text = f'<span class="fact-help muted small">{esc(note)}</span>' if note else ""
    return (f'<div class="fact{" wide" if wide else ""}">'
            f'<dt class="fact-label">{label}</dt>'
            f'<dd><div class="fact-value">{value}</div>{help_text}</dd></div>')


def _render_pool_manage_card(comp: CompetitionRecord, csrf: str,
                             pool_details: Optional[dict]) -> str:
    """Editable pool selection & provisioning override forms (outside #warm so
    polling never clobbers in-progress user input)."""
    if comp.status == "ended" or not pool_details:
        return ""
    entries = pool_details.get("entries") or []
    if not entries:
        return ""
    portal_pools = pool_details.get("portal_pools") or []
    portal_ok = bool(pool_details.get("portal_available"))
    portal_err = pool_details.get("portal_error")
    multi = len(entries) > 1
    action_url = f"/admin/api/competitions/{esc(comp.id)}/pool"
    live_confirm = (' data-confirm="Switch the workshop pool for this live '
                    'competition? New claims will use the selected pool; '
                    'already-claimed boxes stay untouched. Continue?"'
                    if comp.status == "live" else "")

    sections = []
    for index, entry in enumerate(entries):
        s_name = entry.get("scenario_name") or ""
        cur_code = entry.get("pool_code") or ""
        eff = entry.get("effective_spec") or {}
        has_override = bool(entry.get("has_override"))
        has_pw = bool(eff.get("has_password"))

        # --- Pin existing pool form ---
        opts = ['<option value="">Select a workshop pool</option>']
        for p in portal_pools:
            pcode = p.get("code") or ""
            pname = p.get("name") or pcode
            ptpl = p.get("template_vm_id")
            pavail = int(p.get("available") or 0)
            ptot = int(p.get("total") or 0)
            tpl_txt = f"template {ptpl}" if ptpl is not None else "no template"
            sel = " selected" if cur_code and pcode == cur_code else ""
            opts.append(
                f'<option value="{esc(pcode)}"{sel}>'
                f'{esc(pcode)} &middot; {pavail}/{ptot} ready &middot; {esc(tpl_txt)}'
                f'{" &middot; " + esc(pname) if pname != pcode else ""}</option>'
            )
        select_field = (
            f'<label>Existing workshop pool<select name="pool_code">{"".join(opts)}</select></label>'
            if portal_pools else
            '<p class="muted small">'
            + (f'Portal pool list unavailable ({esc(portal_err)}).'
               if portal_err else 'No pools currently listed on the workshop portal.')
            + '</p>'
        )
        manual_field = (
            f'<label>{"Or enter pool code" if portal_pools else "Pool code"}<input name="pool_code_manual" '
            'placeholder="e.g. ABCD12" autocomplete="off"></label>'
            if not portal_ok else ""
        )
        clear_btn = ""
        if cur_code:
            clear_btn = (
                f'<form method="post" action="{action_url}" class="inline" '
                'data-confirm="Clear the pinned pool? The next pre-deploy or '
                'player claim will provision a fresh dedicated pool.">'
                f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                f'<input type="hidden" name="scenario_name" value="{esc(s_name)}">'
                '<input type="hidden" name="mode" value="clear">'
                '<button class="btn danger" type="submit">Clear pin</button></form>'
            )
        pin_label = "Change or clear pool selection" if cur_code else "Use an existing workshop pool"
        pin_id = f"pool-pin-{index}"
        pin_block = (
            f'<details class="admin-disclosure"><summary>{pin_label}</summary>'
            '<div>'
            f'<form method="post" action="{action_url}" id="{pin_id}" class="stack"{live_confirm}>'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="scenario_name" value="{esc(s_name)}">'
            '<input type="hidden" name="mode" value="pin">'
            f'{select_field}{manual_field}'
            '<span class="help">Ending the competition releases its claims and keeps the external pool.</span>'
            '</form>'
            f'<div class="form-foot">{clear_btn}'
            f'<button class="btn primary" type="submit" form="{pin_id}">Use pool</button>'
            '</div></div></details>'
        )

        # --- Provisioning config override form ---
        tpl_val = esc(eff.get("template_vm_id", ""))
        acc_val = str(eff.get("template_vm_access_method") or "ssh").lower()
        user_val = esc(eff.get("template_vm_username", ""))
        count_val = esc(eff.get("vm_count", 2))
        ttl_val = esc(eff.get("guac_link_ttl_seconds", 7200))
        grp_val = str(eff.get("group") or "Challenge")
        password_help_id = f"pool-password-help-{index}"
        password_help_attr = f' aria-describedby="{password_help_id}"' if has_pw else ""
        password_hint = (f'<span class="help pool-password-help" id="{password_help_id}">'
                         'Leave the password blank to keep the current one.</span>' if has_pw else "")
        acc_opts = "".join(
            f'<option value="{m}"{" selected" if acc_val == m else ""}>{m.upper()}</option>'
            for m in ("ssh", "vnc", "rdp")
        )
        grp_opts = "".join(
            f'<option value="{g}"{" selected" if grp_val == g else ""}>{g}</option>'
            for g in ("Challenge", "Workshop", "Generic")
        )
        reprov_check = (
            '<label class="check"><input type="checkbox" name="reprovision" value="1">'
            '<span class="txt">Clear current pool pin after saving'
            '<span class="help">Next claim or pre-deploy will provision a new pool '
            'from these settings.</span></span></label>'
            if cur_code else ""
        )
        reset_form = ""
        if has_override:
            reset_form = (
                f'<form method="post" action="{action_url}" class="inline" '
                'data-confirm="Reset this scenario\'s pool configuration back to '
                'the scenario / pools.yaml defaults?">'
                f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                f'<input type="hidden" name="scenario_name" value="{esc(s_name)}">'
                '<input type="hidden" name="mode" value="reset_override">'
                '<button class="btn ghost" type="submit">Reset to defaults</button></form>'
            )
        summary_badge = (' <span class="tag draft">override active</span>'
                         if has_override else
                         (' <span class="tag ended">not configured</span>'
                          if not eff else ""))
        open_attr = " open" if (has_override or not eff) else ""
        override_id = f"pool-override-{index}"
        override_block = (
            f'<details class="admin-disclosure"{open_attr}>'
            f'<summary>Edit provisioning settings{summary_badge}</summary>'
            '<div>'
            f'<form method="post" action="{action_url}" id="{override_id}" class="stack">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="scenario_name" value="{esc(s_name)}">'
            '<input type="hidden" name="mode" value="override">'
            '<div class="pool-provision">'
            '<fieldset><legend>VM template</legend><div class="form-grid">'
            f'<label>Template VMID<input name="template_vm_id" type="number" min="1" required value="{tpl_val}"></label>'
            f'<label>Access method<select name="template_vm_access_method">{acc_opts}</select></label>'
            f'<label>Template username<input name="template_vm_username" required value="{user_val}" autocomplete="off"></label>'
            f'<label>Template password<input name="template_vm_password" type="password" autocomplete="new-password"{password_help_attr}></label>'
            f'{password_hint}</div></fieldset>'
            '<fieldset><legend>New pool</legend><div class="form-grid">'
            f'<label class="pool-group">Group<select name="group">{grp_opts}</select></label>'
            f'<label>Initial VM count<input name="vm_count" type="number" min="0" value="{count_val}"></label>'
            f'<label>Link lifetime (s)<input name="guac_link_ttl_seconds" type="number" min="60" value="{ttl_val}"></label>'
            '</div></fieldset></div>'
            f'{reprov_check}'
            '</form>'
            f'<div class="form-foot">{reset_form}'
            f'<button class="btn primary" type="submit" form="{override_id}">Save override</button>'
            '</div></div></details>'
        )

        heading = f'<h3>{esc(s_name)}</h3>' if multi else ""
        sections.append(f'<section class="pool-entry stack">{heading}{pin_block}{override_block}</section>')

    return card("Pool configuration & selection", "".join(sections), cls="pool-manage")


def _render_team_networks_card(comp: CompetitionRecord,
                               team_networks: Optional[list],
                               players: list,
                               slots_by_player: Optional[dict],
                               network_access: Optional[dict]) -> str:
    if not getattr(comp, "separate_team_networks", False):
        return ""
    by_player = {p.player_id: p.display_name for p in players}
    nets = team_networks or []
    rows = []
    for n in nets:
        team_label = by_player.get(n.player_id) or n.player_id
        tag_sub = []
        if n.tag is not None:
            tag_sub.append(f"tag {n.tag}")
        if n.subnet:
            tag_sub.append(n.subnet)
        detail = " · ".join(tag_sub) if tag_sub else "–"
        vmids = [
            str(s.claim_vmid)
            for s in ((slots_by_player or {}).get(n.player_id) or [])
            if s.claim_vmid is not None and s.box_released_at is None
        ]
        vm_cell = ", ".join(f"<code>{esc(v)}</code>" for v in vmids) or '<span class="muted">–</span>'
        st_cls = {"ready": "live", "pending": "draft", "deleting": "draft",
                  "error": "ended", "deleted": "ended"}.get(n.status, "muted")
        err_html = (f'<div class="team-claim-error small">{esc(n.error)}</div>'
                    if n.error else "")
        rows.append(
            f'<tr><td data-th="Team"><strong>{esc(team_label)}</strong>{err_html}</td>'
            f'<td data-th="Network"><code>{esc(n.network_id)}</code></td>'
            f'<td data-th="Backend">{esc(n.backend)}'
            f'{f" · {esc(n.zone)}" if n.zone else ""}</td>'
            f'<td data-th="NIC / Detail"><code>{esc(n.nic)}</code> · {esc(detail)}</td>'
            f'<td data-th="VMs">{vm_cell}</td>'
            f'<td data-th="State"><span class="tag {st_cls}">{esc(n.status)}</span></td></tr>'
        )
    hint = _render_network_access_banner(network_access) if network_access and not network_access.get("ready") else ""
    table = (
        '<div class="table-wrap"><table><thead><tr>'
        '<th scope="col">Team</th><th scope="col">Network</th>'
        '<th scope="col">Backend</th><th scope="col">NIC / Detail</th>'
        '<th scope="col">VMs</th><th scope="col">State</th>'
        f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
        if rows else '<p class="meta">No team networks created yet. A dynamic network is provisioned automatically when each team claims a box.</p>'
    )
    return card("Team networks", f"{hint}{table}")


def admin_competition_page(comp: CompetitionRecord, board: dict, players: list,
                           csrf: str, msg: str = "", error: str = "",
                           warm: Optional[dict] = None,
                           pool: Optional[dict] = None,
                           pool_details: Optional[dict] = None,
                           public_base: str = "",
                           predeploy_warn: str = "",
                           team_members: Optional[dict] = None,
                           lineup: Optional[list] = None,
                           tab: str = "overview",
                           audit_rows: Optional[list] = None,
                           slots_by_player: Optional[dict] = None,
                           network_access: Optional[dict] = None,
                           team_networks: Optional[list] = None) -> str:
    if tab not in ADMIN_COMP_TABS and tab != "all":
        tab = "overview"
    now = time.time()
    warm = warm or {"status": "idle"}
    pool = pool or {"status": "unknown"}
    players = [p for p in players if p.status != "removed"]
    rows = []
    scoring = (board.get("competition") or {}).get("scoring")
    board_by_player = {r["player_id"]: r for r in board.get("leaderboard", [])}
    nets_by_player = {n.player_id: n for n in (team_networks or [])}
    show_services = ("services" in scoring if scoring is not None
                     else any(r.get("services") for r in board_by_player.values()))
    service_heading = '<th scope="col">Services up</th>' if show_services else ""
    for p in players if tab in ("teams", "all") else []:
        row = board_by_player.get(p.player_id, {})
        if row:
            score = _score_cell(row, scoring)
        elif p.status == "invited":
            score = '<span class="small muted">not started</span>'
        else:
            score = '<span class="muted">–</span>'
        last = row.get("last_checkin")
        stale = (p.status == "running" and (not last or now - float(last) > 120))
        checkin = (f'<span class="{"stale" if stale else ""}">{esc(_rel_ts(last))}</span>'
                   if (last or p.status == "running") else '<span class="muted">–</span>')
        neutral, danger = [], []
        slots = (slots_by_player or {}).get(p.player_id) or []
        active = comp.status == "live" and p.status in ("invited", "running")
        claimable = any(not s.box_id and not s.box_released_at for s in slots) if slots else not p.box_id
        if active:
            neutral.append(f'<form method="post" action="/admin/players/{esc(p.player_id)}/recover-seat" class="inline">'
                           f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                           f'<button class="btn">Seat recovery code</button></form>')
        if active and claimable:
            neutral.append(f'<form method="post" action="/admin/players/{esc(p.player_id)}/retry-claim" class="inline">'
                           f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                           f'<button class="btn">Retry VM</button></form>')
            neutral.append(f'<form method="post" action="/admin/players/{esc(p.player_id)}/reissue" class="inline">'
                           f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                           f'<button class="btn">Reissue code</button></form>')
        if p.status in ("running", "finished"):
            danger.append(f'<form method="post" action="/admin/players/{esc(p.player_id)}/disqualify" class="inline"'
                          f' data-confirm="Disqualify: keeps their box and clock, drops them from the board. Continue?">'
                          f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                          f'<button class="btn danger">Disqualify</button></form>')
        if p.status == "disqualified":
            # §7.1: disqualification is a board exclusion and the run is still
            # alive, so the row offers Reinstate and Remove (the only verb that
            # releases the box and frees the seat).
            neutral.append(f'<form method="post" action="/admin/players/{esc(p.player_id)}/reinstate" class="inline">'
                           f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                           f'<button class="btn">Reinstate</button></form>')
        if p.status in ("invited", "running", "finished", "disqualified"):
            danger.append(f'<form method="post" action="/admin/players/{esc(p.player_id)}/remove" class="inline"'
                          f' data-confirm="Remove this player from the competition?">'
                          f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                          f'<button class="btn danger">Remove</button></form>')
        if (any(s.box_id and s.claim_uid for s in slots) if slots else p.box_id and p.claim_uid):
            neutral.append(f'<form method="post" action="/admin/players/{esc(p.player_id)}/release_box" class="inline"'
                           f' data-confirm="Release the currently bound VMs for this team?">'
                           f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                           f'<button class="btn">Release box</button></form>')
        sep = '<span class="act-sep" aria-hidden="true"></span>' if neutral and danger else ""
        actions = "".join(neutral) + sep + "".join(danger)
        actions_cell = '<span class="muted">–</span>'
        if actions:
            actions_cell = (f'<div class="menu-wrap"><button type="button" class="btn sm ghost" '
                            f'data-menu-btn aria-haspopup="true" aria-expanded="false" '
                            f'aria-label="Actions for {esc(p.display_name)}">'
                            f'Actions <span aria-hidden="true">▾</span></button>'
                            f'<div class="menu" hidden>{actions}</div></div>')
        claim_note = (f'<div class="team-claim-error small">{esc(p.claim_error)}</div>'
                      if getattr(p, "claim_error", None) else "")
        handles = [handle for handle, _added
                   in ((team_members or {}).get(p.player_id) or [])]
        team_note = ""
        if handles:
            team_note = (f'<div class="muted small">{len(handles) + 1}/'
                         f'{max(1, comp.max_team_members)} members: '
                         f'{esc(p.display_name)} (captain), '
                         f'{esc(", ".join(handles))}</div>')
        box_count = (board.get("competition") or {}).get("box_count", 1)
        if box_count > 1:
            got = len(row.get("boxes") or [])
            team_note += (f'<div class="muted small">{got}/{box_count} '
                          f'boxes joined</div>')
        if getattr(comp, "separate_team_networks", False):
            tnet = nets_by_player.get(p.player_id)
            if tnet is not None:
                team_note += (f'<div class="muted small">Network: '
                              f'<code>{esc(tnet.network_id)}</code> '
                              f'({esc(tnet.status)})</div>')
                if tnet.error:
                    claim_note += f'<div class="team-claim-error small">{esc(tnet.error)}</div>'
            for s in slots:
                if getattr(s, "network_error", None):
                    claim_note += f'<div class="team-claim-error small">{esc(s.network_error)}</div>'
        status_label, status_color = _PLAYER_STATUS.get(p.status, (p.status.title(), "muted"))
        services = (f'<td data-th="Services">{_service_dots(row.get("services"))}</td>'
                    if show_services else "")
        rows.append(f"""<tr><td class="admin-identity" data-th=""><strong>{esc(p.display_name)}</strong>{team_note}{claim_note}</td>
<td data-th="Status"><span class="tag {esc(status_color)}">{esc(status_label)}</span></td>
<td class="r" data-th="Score">{score}</td>
{services}
<td class="num r" data-th="Check-in">{checkin}</td>
<td class="r" data-th="">{actions_cell}</td></tr>""")
    header_control = ""
    join_control = ""
    extend_control = ""
    end_control = ""
    pause_control = ""
    delete_control = ""
    if comp.status == "draft":
        header_control = f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/start" class="inline"><input type="hidden" name="csrf" value="{esc(csrf)}"><button class="btn primary">Start competition</button></form>'
        delete_control = f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/end" class="inline" data-confirm="Discard this draft and release any pre-deployed boxes?"><input type="hidden" name="csrf" value="{esc(csrf)}"><button class="btn danger">Discard draft</button></form>'
    if comp.status == "live":
        verb, label = ("close-join", "Close joins") if comp.join_open else ("open-join", "Reopen joins")
        join_control = f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/{verb}" class="inline"><input type="hidden" name="csrf" value="{esc(csrf)}"><button class="btn">{label}</button></form>'
        extend_control = f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/extend" class="inline"><input type="hidden" name="csrf" value="{esc(csrf)}"><label class="small">Extend (min)<input class="input-sm" name="minutes" type="number" min="1" max="360" value="15"></label><button class="btn">Extend</button></form>'
        if comp.paused_at is not None:
            pause_control = (f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/resume" class="inline" '
                             f'data-confirm="Resume scoring and VM access? The engine pays back the paused time and the portal resumes the VMs.">'
                             f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                             f'<button class="btn primary">Resume competition</button></form>')
        else:
            pause_control = (f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/pause" class="inline" '
                             f'data-confirm="Pause the whole competition? Scoring, sweeps and VM access stop; the engine asks the portal to suspend every pool VM. Nothing is scored until you resume.">'
                             f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                             f'<button class="btn danger">Pause competition</button></form>')
        end_control = f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/end" class="inline" data-confirm="End the competition for everyone?"><input type="hidden" name="csrf" value="{esc(csrf)}"><button class="btn danger">End competition</button></form>'
    if comp.status == "ended":
        header_control = f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/rerun" class="inline"><input type="hidden" name="csrf" value="{esc(csrf)}"><button class="btn primary">Rerun competition</button></form>'
        delete_control = f'<form method="post" action="/admin/api/competitions/{esc(comp.id)}/delete" class="inline" data-confirm="Remove this competition and its player records? This cannot be undone."><input type="hidden" name="csrf" value="{esc(csrf)}"><button class="btn danger">Remove competition</button></form>'
    join_path = f"/c/{comp.slug}/join"
    join_base = (public_base or "").rstrip("/")
    join_url = join_base + join_path
    join_url_display = (f"{esc(join_base)}<wbr>" if join_base else "") + esc(join_path)
    csv_btn = (f'<a class="btn ghost" href="/admin/api/competitions/{esc(comp.id)}'
               f'/export.csv">Export CSV</a>'
               if comp.status in ("live", "ended") else "")
    warm_block = ""
    if comp.status != "ended" and tab in ("boxes", "all"):
        requested = int(warm.get("requested") or 0)
        state = warm.get("status")
        if state == "running":
            note = f'<p class="meta">Pre-deploying {requested} boxes…</p>'
        elif state == "queued":
            note = ('<p class="meta">Queued: another competition is filling its '
                    'pool first (the portal provisions one pool at a time).</p>')
        elif state == "ready":
            done = warm.get("finished_at")
            note = ('' if done is not None and now - float(done) > 10
                    else callout("ok", "Box pre-deployment completed."))
        elif state in ("timeout", "error"):
            note = callout("error", esc(warm.get("error") or "Pre-deploy did not finish."))
        else:
            note = ('<p class="meta">Pre-deploy boxes now to avoid cloning them when teams join.</p>')
        default_count = min(max(1, int(comp.max_players or 8)), 64)
        # A competition with nothing to clone from must not offer a button
        # whose only outcome is a failed job.
        blocked = bool(predeploy_warn)
        stale_pin = (pool.get("status") == "unpinned"
                     and bool(comp.workshop_pool_code))
        pool_entries = (pool_details or {}).get("entries") or []
        has_ready_detail = len(pool_entries) == 1 and pool_entries[0].get("status") == "ok"
        if blocked:
            pool_line = callout("warn", esc(predeploy_warn))
        elif pool.get("status") == "ok" and not has_ready_detail:
            pool_line = (f"<p class=\"meta\">{int(pool.get('available') or 0)} of "
                         f"{int(pool.get('total') or 0)} boxes ready to claim</p>")
        elif stale_pin:
            pool_line = callout(
                "warn",
                "The pool this competition used is gone from the portal; "
                "the next pre-deploy or join clones a fresh one from the "
                "scenario template.")
        elif pool.get("status") == "unpinned":
            pool_line = '<p class="meta">No boxes pre-deployed yet.</p>'
        elif pool.get("status") == "unavailable":
            pool_line = '<p class="meta">Pool count unavailable right now.</p>'
        else:
            pool_line = ""
        if state == "idle" and (blocked or stale_pin
                                or pool.get("status") not in ("unpinned",
                                                               "unknown")):
            note = ""
        warm_button = (f'<button class="btn" type="submit" disabled title="{esc(predeploy_warn)}">Pre-deploy</button>'
                       if blocked else '<button class="btn" type="submit">Pre-deploy</button>')
        pool_overview = _render_pool_overview(pool_details)
        warm_block = f"""<div id="warm" data-poll="10000" class="admin-stack">
<section class="card admin-predeploy"><div class="stack">
<h2>Pre-deploy boxes</h2>{pool_line}{note}</div>
<form method="post" action="/admin/api/competitions/{esc(comp.id)}/warm" class="warm-form">
<input type="hidden" name="csrf" value="{esc(csrf)}">
<label class="small">Boxes <input class="input-md" name="count" type="number" min="1" max="64" value="{default_count}"></label>
{warm_button}</form></section>{pool_overview}</div>"""
    pool_manage_card = _render_pool_manage_card(comp, csrf, pool_details)
    schedule_value = "Not scheduled"
    cancel_btn = ""
    schedule_controls = ""
    if comp.status in ("draft", "live"):
        scheduled = comp.scheduled_end_at
        if scheduled:
            cancel_btn = (
                f' <form method="post" action="/admin/api/competitions/'
                f'{esc(comp.id)}/schedule-end" class="inline">'
                f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                f'<input type="hidden" name="ends_at" value="">'
                f'<button class="btn ghost">Cancel scheduled end</button></form>')
            schedule_value = (f'{esc(_fmt_ts(scheduled))} · in '
                              f'{_countdown_span(scheduled - now)}')
        confirm_attr = (' data-confirm="End the competition automatically at '
                        'the picked time? Runs still in progress stop and '
                        'boxes are torn down. Continue?"'
                        if comp.status == "live" else "")
        schedule_controls = (
            f'<form method="post" action="/admin/api/competitions/'
            f'{esc(comp.id)}/schedule-end" class="inline"{confirm_attr}>'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<label class="small">End time (engine local)'
            f'<input type="datetime-local" name="ends_at" step="60" '
            f'aria-describedby="help-scheduled-end" '
            f'value="{_fmt_dt_input(scheduled) if scheduled else ""}" '
            f'min="{_fmt_dt_input(now)}"></label> '
            f'<button class="btn">{"Update" if scheduled else "Schedule end"}</button>'
            f'</form>')
    elif comp.scheduled_end_at:
        schedule_value = esc(_fmt_ts(comp.scheduled_end_at))
    auto_end_btn = ""
    if comp.status in ("draft", "live"):
        verb = "Disable" if comp.auto_end else "Enable"
        auto_end_btn = (
            f' <form method="post" action="/admin/api/competitions/'
            f'{esc(comp.id)}/toggle-auto-end" class="inline">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<button class="btn">{verb}</button></form>')
    base = f"/admin/competitions/{esc(comp.id)}"
    n_players = len(players)
    tab_items = [
        ("overview", "Overview", base),
        ("teams", f"Teams ({n_players})", f"{base}/teams"),
        ("boxes", "Boxes & pool", f"{base}/boxes"),
        ("settings", "Settings", f"{base}/settings"),
        ("activity", "Activity", f"{base}/activity"),
    ]
    head = page_header(
        comp.name, badge=comp_status_tag(comp.status),
        meta=esc(" · ".join(lineup or [comp.scenario_name])),
        actions=header_control,
        crumbs=crumbs(("Dashboard", "/admin"))) + tabs(tab_items, tab)
    pause_flash = ""
    if comp.paused_at is not None:
        cut_state = getattr(comp, "pause_state", "paused") or "paused"
        cut_note = {"pausing": "cutting VM access (portal job running)",
                    "cut_failed": "VM cut incomplete; retrying automatically",
                    "paused": "all pool VMs cut",
                    "resuming": "restoring VM access (portal job running)",
                    "resume_failed": "VM restore incomplete; retrying automatically"}.get(
                        cut_state, cut_state)
        since = _fmt_ts(comp.paused_at)
        pause_flash = callout("warn", (
            f"<strong>Competition paused</strong> since {esc(since)}: "
            f"{esc(cut_note)}. Scoring, sweeps and access are frozen; "
            f"resume to give the paused time back."))
    flash = (pause_flash +
             (callout("ok", esc(msg)) if msg else "") +
             (callout("error", esc(error)) if error else ""))

    bodies = []
    # tab="all" stacks every section (print/test view); normal use is one tab.
    for t in (ADMIN_COMP_TABS if tab == "all" else (tab,)):
        if t == "overview":
            if pool.get("status") == "ok":
                pool_ready = f'{int(pool.get("available") or 0)} / {int(pool.get("total") or 0)}'
            else:
                pool_ready = {"unpinned": "Not provisioned", "unavailable": "Unavailable"}.get(
                    pool.get("status"), "–")
            if comp.status == "ended":
                pool_ready = "Released"
            pool_link = f'<a href="{base}/boxes">Boxes &amp; pool</a>'
            team_total = f'{n_players} / {comp.max_players}' if comp.max_players else str(n_players)
            board_rows = (board.get("leaderboard") or [])[:10]
            board_note = ("Hidden on the player site — showing the full board"
                          if comp.leaderboard_hidden else "Top 10 teams")
            empty_board = ("Scores appear once teams start their runs."
                           if comp.status != "ended" else "No scores recorded.")
            board_block = f"""<section class="card board">
<div class="card-head"><div><h2>Leaderboard</h2><p class="meta">{board_note}</p></div>
<div class="row-actions">{button("Player view", kind="ghost", href=f"/c/{comp.slug}")}{csv_btn}</div></div>
<div id="board" data-poll="15000" data-live="score" data-comp="{esc(comp.id)}">{_board_table(board_rows, empty_board, scoring=scoring)}</div>
</section>"""
            if comp.status == "ended":
                overview = board_block
            else:
                if comp.status == "draft":
                    join_state = "Teams can join once you start the competition."
                else:
                    join_state = "Joins open" if comp.join_open else "Joins closed"
                join_card = f"""<section class="card stack"><h2>Team access</h2>
<div class="row"><p class="meta">{join_state}</p>{join_control}</div>
<div class="fact"><div class="row"><span class="fact-label">Join URL</span>{_copy_btn(join_url, "Copy link")}</div>
<div class="admin-copy-field"><code>{join_url_display}</code></div></div>
</section>"""
                timing_card = ""
                if comp.status == "live":
                    timing = (_competition_ends_line(comp, now)
                              if comp.scheduled_end_at else "No scheduled end")
                    timing_card = f"""<section class="card stack"><h2>Competition timing</h2>
<p class="meta">{timing}</p>
<div class="admin-inline-form">{pause_control}</div>
<div class="admin-inline-form">{extend_control}</div>
<div class="admin-end-row">{end_control}</div></section>"""
                overview = f"""<div class="admin-overview-grid">
<div class="admin-stack">{join_card}{timing_card}</div>{board_block}
</div>"""
            inner = ('<div class="admin-stack">' +
                     stats(stat("Teams", esc(team_total), f'<a href="{base}/teams">View roster</a>'),
                           stat("Run length", esc(_fmt_duration(comp.duration_s))),
                           stat("Pool ready", esc(pool_ready), pool_link)) +
                     overview + '</div>')
        elif t == "teams":
            roster_empty = ("No teams yet. Share the join link from the Overview tab."
                            if comp.status != "ended" else "No teams joined this competition.")
            roster_rows = "".join(rows) or (
                f'<tr><td colspan="{6 if show_services else 5}" class="empty" data-th="">'
                f'{roster_empty}</td></tr>')
            inner = f"""<div id="roster" data-poll="15000" data-live="score" data-comp="{esc(comp.id)}">
    <section class="admin-list"><div class="card-head"><h2>Team roster</h2><span class="meta">{_players_joined(n_players, comp.max_players)}</span></div>
    <div class="table-wrap"><table class="roster"><thead><tr><th scope="col">Team</th><th scope="col">Status</th><th class="r" scope="col">Score</th>{service_heading}<th class="r" scope="col">Last check-in</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>{roster_rows}</tbody></table></div></section>
    </div>"""
        elif t == "boxes":
            nets_card = _render_team_networks_card(
                comp, team_networks, players, slots_by_player, network_access)
            inner = ((warm_block + nets_card + pool_manage_card) if warm_block else empty_state(
                "Pool released", "This competition has ended, so its VM pool is gone."))
        elif t == "settings":
            dz = ""
            if delete_control:
                consequence = ("Discard the draft and release its pre-deployed boxes."
                               if comp.status == "draft" else
                               "Permanently remove the competition and its player records.")
                dz = (f'<section class="danger-zone"><h2>Remove competition</h2><div class="dz-row">'
                      f'<p>{consequence}</p>{delete_control}</div></section>')
            net_toggle_btn = ""
            if comp.status == "draft":
                net_verb = "Disable" if comp.separate_team_networks else "Enable"
                net_toggle_btn = (
                    f' <form method="post" action="/admin/api/competitions/'
                    f'{esc(comp.id)}/toggle-team-networks" class="inline">'
                    f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                    f'<button class="btn">{net_verb}</button></form>')
            net_hint = esc(_network_access_inline_hint(network_access))
            net_lock = ("" if comp.status == "draft"
                        else '<p class="muted small">Locked after competition start.</p>')
            inner = f"""<div class="admin-config-grid">
<section class="card stack"><h2>Scheduled end</h2>
<p class="meta">{schedule_value}</p>
<p class="help" id="help-scheduled-end">At the scheduled time, active runs stop and the competition releases its boxes. Adding overtime also moves the scheduled end.</p>
<div class="admin-inline-form">{schedule_controls}{cancel_btn}</div>
</section>
<section class="card stack"><h2>Auto-end</h2>
<p class="help">After joins close, release the pool when the final team finishes.</p>
<div class="row"><strong>{'On' if comp.auto_end else 'Off'}</strong>{auto_end_btn}</div>
</section>
<section class="card stack"><h2>Separate team networks</h2>
<p class="help">{net_hint}</p>
<div class="row"><strong>{'On' if comp.separate_team_networks else 'Off'}</strong>{net_toggle_btn}</div>
{net_lock}
</section>
</div>{dz}"""
        else:  # activity
            out = []
            for r in (audit_rows or []):
                out.append(f'<tr><td class="admin-identity" data-th="">{_audit_action(r.action)}</td>'
                           f'<td class="num" data-th="Time">{esc(_fmt_ts(r.ts))}</td>'
                           f'<td data-th="Actor">{esc(r.actor)}</td>'
                           f'<td data-th="Detail">{_audit_detail_cell(r.details_json)}</td></tr>')
            audit_body = "".join(out) or ('<tr><td colspan="4" class="empty">'
                                          'Nothing logged for this competition yet.</td></tr>')
            inner = ('<section class="admin-list"><div class="card-head"><h2>Recent activity</h2>'
                     '<a class="btn sm ghost" href="/admin/audit?competition='
                     f'{esc(comp.slug)}">Full audit log</a></div>'
                     '<div class="table-wrap"><table class="audit-table"><thead><tr><th scope="col">Action</th>'
                     '<th scope="col">Time (local)</th><th scope="col">Actor</th><th scope="col">Detail</th>'
                     f'</tr></thead><tbody>{audit_body}</tbody></table></div></section>')
        bodies.append(inner)
    body = head + flash + f'<div class="admin-stack">{"".join(bodies)}</div>'
    # Mutating forms carry ?tab= so the server returns you to this tab. Only
    # same-origin admin action URLs are touched.
    if tab != "all":
        body = re.sub(r'action="(/admin/(?:api/competitions|players)/[^"?]+)"',
                      lambda m: f'action="{m.group(1)}?tab={tab}"', body)
    return layout(comp.name, body, comp=comp, admin=True, current="admin")
