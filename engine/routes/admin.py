"""Admin dashboard, competition management, and player management routes."""
import hmac
import json
import os
import re
import time
from typing import Optional
from urllib.parse import quote, urlencode

from engine import auth, claims, competition, leaderboard, scenario as scenario_mod, web, workshop


class AdminRoutesMixin:
    """Admin-authenticated HTML and mutation routes."""

    def _render_admin_dashboard(self, session) -> None:
        comps = self.store.list_competitions()
        counts_map = self.store.count_players_by_competition()
        counts = {c.id: counts_map.get(c.id, 0) for c in comps}
        pool_warn = {}
        for comp in comps:
            if comp.status == "ended":
                continue
            if claims.predeploy_blocker(self.store, comp, check_pin=False):
                pool_warn[comp.id] = claims.POOL_SOURCE_MISSING_SHORT
        self._send_html(200, web.admin_dashboard_page(
            comps, counts, session.csrf_token, pool_warn=pool_warn,
            pool_counts=claims.portal_pool_counts()))

    _AUDIT_LIMIT_DEFAULT = 200
    _AUDIT_LIMIT_MAX = 1000
    # The audit log is append-only and list_audit() reads a bounded window of
    # it, so a filtered view searches a window too: wider than the page,
    # fixed in size, and stated on the page.
    _AUDIT_FILTER_SCAN = 2000

    def _render_admin_audit(self, query: dict) -> None:
        raw_limit = (query.get("limit") or [""])[0]
        try:
            limit = int(raw_limit) if raw_limit else self._AUDIT_LIMIT_DEFAULT
        except ValueError:
            limit = self._AUDIT_LIMIT_DEFAULT
        limit = max(1, min(limit, self._AUDIT_LIMIT_MAX))
        wanted = (query.get("competition") or [""])[0].strip()[:120]
        comp = None
        if wanted:
            comp = (self.store.get_competition_by_slug(wanted)
                    or self.store.get_competition(wanted))
        comps = self.store.list_competitions()
        scan = self._AUDIT_FILTER_SCAN if wanted else None
        rows = self.store.list_audit(limit=scan or limit)
        if wanted:
            keep = comp.id if comp is not None else wanted
            rows = [r for r in rows if r.competition_id == keep][:limit]
        player_names = {}
        for r in rows:
            if r.player_id and r.player_id not in player_names:
                player = self.store.get_player(r.player_id)
                if player is not None:
                    player_names[r.player_id] = player.display_name
        self._send_html(200, web.admin_audit_page(
            rows, comps,
            competition_id=(comp.id if comp is not None else ""),
            limit=limit, limit_max=self._AUDIT_LIMIT_MAX, scan=scan,
            unknown_filter=(wanted if (wanted and comp is None) else ""),
            player_names=player_names))

    def _render_admin_new_competition(self, session, error: str = "",
                                      values: Optional[dict] = None) -> None:
        sync_errors = scenario_mod.sync_box_scenarios(self.store)
        if sync_errors:
            error = error or "; ".join(sync_errors[:3])
        self._send_html(200 if not error else 400, web.admin_new_competition_page(
            scenario_mod.admin_picker_rows(), session.csrf_token,
            error, values=values))

    def _render_admin_competition(self, session, comp_id: str,
                                  msg: str = "", error: str = "",
                                  tab: str = "") -> None:
        tab = tab or getattr(self, "_admin_tab", "") or "overview"
        comp = self.store.get_competition(comp_id)
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "It may have been removed.", "/admin", admin=True))
            return
        board = competition.leaderboard_payload(self.store, comp)
        players = self.store.list_players(comp.id)
        pool = claims.live_pool_status(comp, self.store)
        self._send_html(200, web.admin_competition_page(
            comp, board, players, session.csrf_token, msg, error,
            warm=claims.warm_status(comp.id),
            team_members=self.store.team_members_by_competition(comp.id),
            lineup=[name for name, _version in
                    (self.store.get_competition_scenarios(comp.id) or
                     [(comp.scenario_name, comp.scenario_version)])],
            pool=pool,
            predeploy_warn=claims.predeploy_blocker(
                self.store, comp, pool=pool) or "",
            public_base=self._public_base(),
            tab=tab,
            audit_rows=([r for r in self.store.list_audit(limit=1000)
                         if r.competition_id == comp.id][:100]
                        if tab == "activity" else None)))


    def _handle_admin_login(self) -> None:
        if self._rate_limited():
            return
        try:
            form = self._read_form()
        except Exception:
            self._render_login_page("Malformed login request.", status=400)
            return
        cookie_tok = self._cookie(self.LOGIN_CSRF_COOKIE) or ""
        if not cookie_tok or not hmac.compare_digest(str(form.get("csrf", "")),
                                                      cookie_tok):
            self._render_login_page("This form expired — reload and try again.",
                                    status=403)
            return
        username = str(form.get("username", ""))
        password = str(form.get("password", ""))
        if not auth.check_credentials(username, password):
            # A failed operator login is exactly what the audit log exists for; it
            # never names the password.
            self.store.add_audit(
                "admin", "admin_login_failed", None, None,
                details_json=json.dumps({"username": username[:60]}),
                remote_addr=self.client_address[0]
                if self.client_address else None)
            self._render_login_page("Invalid username or password.")
            return
        self.store.add_audit(
            "admin", "admin_login", None, None,
            remote_addr=self.client_address[0]
            if self.client_address else None)
        token, _csrf = auth.new_session(self.store, username)
        secure = self._is_https()
        sec_attr = "; Secure" if secure else ""
        self._pending_cookie = (f"{self.LOGIN_CSRF_COOKIE}=; Path=/admin/login; "
                                f"HttpOnly; SameSite=Lax; Max-Age=0{sec_attr}")
        self._send_html(303, "", extra_headers={
            "Location": "/admin",
            "Set-Cookie": auth.cookie_value(token, secure=secure),
        })

    def _handle_admin_logout(self) -> None:
        if not self._same_origin_post():
            self._send_html(403, web.error_page(
                403, "Forbidden", "Cross-site logout refused.", "/admin", admin=True))
            return
        token = self._cookie(auth.COOKIE_NAME)
        if token:
            self.store.delete_admin_session(auth.hash_session(token))
        self._send_html(303, "", extra_headers={
            "Location": "/admin/login",
            "Set-Cookie": auth.clear_cookie(),
        })


    def _handle_admin_new_competition(self, session) -> None:
        try:
            raw_form = self._read_form_lists()
        except Exception:
            self._render_admin_new_competition(session, "Malformed form.")
            return
        form = {k: v[0] for k, v in raw_form.items()}
        submitted = {**form, "scenario": [str(v) for v in raw_form.get("scenario", [])]}
        if not self._check_csrf(session, form):
            self._send_html(403, web.error_page(
                403, "Invalid CSRF token",
                "Go back, reload the page, and try again.", "", admin=True))
            return
        name = str(form.get("name", "")).strip()
        try:
            max_players = int(form.get("max_players", "32"))
            max_team_members = int(form.get("max_team_members", "10"))
            duration_min = int(form.get("duration_min", "120"))
        except ValueError:
            self._render_admin_new_competition(
                session, "Players, members and duration must be numbers.",
                values=submitted)
            return
        # The picker is a multi-select lineup; one value is a one-entry lineup,
        # so nothing downstream can tell the difference for a single box.
        scen_vals = [str(v) for v in raw_form.get("scenario", [])]
        lineup, seen_names = [], set()
        for val in scen_vals:
            s_name, _, s_ver = val.rpartition("|")
            try:
                s_version = int(s_ver)
            except ValueError:
                self._render_admin_new_competition(
                    session, "Pick a scenario from the list.",
                    values=submitted)
                return
            if not s_name or s_name in seen_names:
                self._render_admin_new_competition(
                    session, "Pick at least one scenario (each only once).",
                    values=submitted)
                return
            seen_names.add(s_name)
            lineup.append((s_name, s_version))
        if not lineup:
            self._render_admin_new_competition(
                session, "Pick a scenario from the list.",
                values=submitted)
            return
        # The picker only offers the box folder's current versions, so a
        # mismatch here is a stale form: competitions migrate forward, never
        # back-compatible. Enforced per lineup entry.
        sync_errors = scenario_mod.sync_box_scenarios(self.store)
        if sync_errors:
            self._render_admin_new_competition(
                session, "Scenario folder: " + "; ".join(sync_errors[:3]),
                values=submitted)
            return
        for s_name, s_version in lineup:
            current = scenario_mod.current_box_scenario(s_name)
            if current is not None and s_version != current[0]:
                self._render_admin_new_competition(
                    session,
                    f"Scenario {s_name} v{s_version} is not current "
                    f"(engine has v{current[0]}); versions are not migrated in "
                    f"place -- discard this submission and recreate the "
                    f"competition from the current scenario with "
                    f"'New competition' on the admin console (/admin).",
                    values=submitted)
                return
            if self.store.get_scenario(s_name, s_version) is None:
                self._render_admin_new_competition(
                    session,
                    f"Scenario {s_name} v{s_version} is not on the "
                    "engine; the engine's box folder has no such scenario.",
                    values=submitted)
                return
        slug = competition.derive_slug(
            name, {c.slug for c in self.store.list_competitions()})
        try:
            theme = json.dumps({"accent": web.sanitize_accent(form.get("accent") or "#5f4a38")})
            comp = competition.create_competition(
                self.store, slug=slug, name=name,
                scenario_name=lineup[0][0], scenario_version=lineup[0][1],
                max_players=max_players, duration_s=max(60, duration_min * 60),
                theme_json=theme, join_instructions=None,
                auto_end=form.get("auto_end") in ("1", "on", "true"),
                max_team_members=max_team_members, scenarios=lineup)
        except (ValueError, TypeError) as exc:
            self._render_admin_new_competition(session, str(exc), values=submitted)
            return
        self.store.add_audit(session.username, "competition_create", comp.id,
                             details_json=json.dumps({"slug": comp.slug}),
                             remote_addr=self.client_address[0] if self.client_address else None)
        self._redirect(f"/admin/competitions/{comp.id}")

    def _handle_admin_competition_action(self, comp_id: str, action: str) -> None:
        ok, actor, session, _via = self._admin_actor()
        if not ok:
            self._send_json(403, {"error": "admin authentication required"})
            return
        try:
            form = self._read_form()
        except Exception:
            form = {}
        if not self._check_csrf(session, form):
            self._send_json(403, {"error": "invalid CSRF token"})
            return
        comp = self.store.get_competition(comp_id)
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "It may have been removed.", "/admin", admin=True))
            return
        if action == "leaderboard-visibility":
            hidden = str(form.get("hidden", "")) not in ("", "0", "false")
            self.store.set_leaderboard_hidden(comp.id, hidden)
            self.store.add_audit(actor, "competition_leaderboard_visibility",
                                 comp.id,
                                 details_json=json.dumps({"hidden": hidden}),
                                 remote_addr=self.client_address[0]
                                 if self.client_address else None)
            back = str(form.get("back", ""))
            self._redirect(back if back.startswith("/") and
                           not back.startswith("//") else "/admin")
            return
        if action == "extend":
            # Overtime: move every live run's RECEIPT-clock deadline. Metadata
            # only -- no clocks pause, no scoring changes, no box restarts.
            comp = self.store.get_competition(comp_id)
            try:
                minutes = int(str(form.get("minutes", "15")).strip())
            except (TypeError, ValueError):
                minutes = 0
            try:
                res = competition.extend_competition_with_pool(
                    self.store,
                    comp,
                    minutes,
                    actor=actor,
                    remote_addr=self.client_address[0] if self.client_address else None,
                    extend_pool_fn=claims.extend_pool_expiry,
                )
            except competition.ExtendRefused as exc:
                message = ("Competition is not live." if comp.status != "live"
                           else str(exc))
                if session is None:
                    self._send_json(400 if comp.status == "live" else 409,
                                    {"error": message})
                else:
                    self._render_admin_competition(session, comp.id,
                                                   error=message)
                return
            report = res["report"]
            bump = res["vm_bump"]
            scheduled_moved_to = res["scheduled_moved_to"]
            if session is None:
                self._send_json(200, {"ok": True, **report, "vm_bump": bump})
                return
            note = (f"Extended {len(report['extended'])} run(s) by "
                    f"{minutes} min.")
            resumed = len(report["resumed"])
            if resumed:
                note += f" {resumed} finished run(s) resumed."
            if scheduled_moved_to is not None:
                note += (f" Scheduled end moved to "
                         f"{competition.format_scheduled_end(scheduled_moved_to)}.")
            if not bump.get("bumped"):
                reason = bump.get("reason") or ""
                if reason and "headroom" not in reason:
                    note += f" VM clocks: {reason}"
            self._redirect(f"/admin/competitions/{comp.id}?msg="
                           + note.replace(" ", "+"))
            return
        if action == "schedule-end":
            if comp.status not in ("draft", "live"):
                message = (f"A scheduled end can only be set on a draft or "
                           f"live competition; this one is {comp.status}.")
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id,
                                                   error=message)
                return
            raw = str(form.get("ends_at", "")).strip()
            if not raw:
                was = comp.scheduled_end_at
                self.store.update_competition(comp.id, scheduled_end_at=None)
                self.store.add_audit(
                    actor, "competition_schedule_end_cleared", comp.id,
                    details_json=json.dumps({"scheduled_end_at": was}),
                    remote_addr=self.client_address[0]
                    if self.client_address else None)
                if session is None:
                    self._send_json(200, {"ok": True, "scheduled_end_at": None})
                    return
                self._redirect(f"/admin/competitions/{comp.id}?msg="
                               + quote("Scheduled end removed; the "
                                       "competition is ended by hand again."))
                return
            try:
                when = competition.parse_scheduled_end(raw, time.time())
                comp = competition.schedule_end(self.store, comp, when)
            except competition.ScheduleRefused as exc:
                if session is None:
                    self._send_json(400, {"error": str(exc)})
                else:
                    self._render_admin_competition(session, comp.id,
                                                   error=str(exc))
                return
            cut = sum(1 for p in self.store.list_players(comp.id)
                      if p.status == "running" and p.ends_at is not None
                      and p.ends_at > when)
            self.store.add_audit(
                actor, "competition_schedule_end", comp.id,
                details_json=json.dumps({
                    "scheduled_end_at": when,
                    "scheduled_end": competition.format_scheduled_end(when),
                    "runs_cut_short": cut}),
                remote_addr=self.client_address[0]
                if self.client_address else None)
            note = (f"Competition ends automatically at "
                    f"{competition.format_scheduled_end(when)} "
                    f"(in {web._fmt_duration(when - time.time())}).")
            if cut:
                note += (f" {cut} running player"
                         f"{'s' if cut != 1 else ''} will be stopped then.")
            if session is None:
                self._send_json(200, {"ok": True, "scheduled_end_at": when})
                return
            self._redirect(f"/admin/competitions/{comp.id}?msg="
                           + quote(note))
            return
        if action == "rerun":
            if comp.status != "ended":
                if session is None:
                    self._send_json(409, {"error": "only ended competitions can be rerun"})
                else:
                    self._send_html(409, web.error_page(
                        409, "Not rerunnable",
                        "Only ended competitions can be rerun.",
                        f"/admin/competitions/{comp.id}", admin=True))
                return
            # A rerun pins the old scenario version; if the box folder has
            # moved on for any lineup entry, refuse rather than silently run a
            # stale rubric.
            lineup = self.store.get_competition_scenarios(comp.id) or \
                [(comp.scenario_name, comp.scenario_version)]
            for s_name, s_ver in lineup:
                current = scenario_mod.current_box_scenario(s_name)
                if current is not None and s_ver != current[0]:
                    message = (f"Scenario {s_name} v{s_ver} "
                               f"is not current (engine has v{current[0]}); migrate "
                               f"this competition by creating a new one on the "
                               f"current version.")
                    if session is None:
                        self._send_json(409, {"error": message})
                    else:
                        self._send_html(409, web.error_page(
                            409, "Scenario version moved on", message,
                            f"/admin/competitions/{comp.id}", admin=True))
                    return
            taken = {c.slug for c in self.store.list_competitions()}
            try:
                new = competition.create_competition(
                    self.store, slug=competition.derive_slug(comp.name, taken),
                    name=comp.name, scenario_name=lineup[0][0],
                    scenario_version=lineup[0][1],
                    max_players=comp.max_players, duration_s=comp.duration_s,
                    workshop_pool_code=None,
                    theme_json=comp.theme_json,
                    join_instructions=comp.join_instructions,
                    auto_end=comp.auto_end,
                    max_team_members=comp.max_team_members,
                    scenarios=lineup)
            except (ValueError, TypeError) as exc:
                if session is None:
                    self._send_json(400, {"error": str(exc)})
                else:
                    self._send_html(400, web.error_page(
                        400, "Could not rerun", str(exc),
                        f"/admin/competitions/{comp.id}", admin=True))
                return
            self.store.add_audit(actor, "competition_rerun", comp.id,
                                 details_json=json.dumps(
                                     {"new_competition": new.id, "slug": new.slug}),
                                 remote_addr=self.client_address[0] if self.client_address else None)
            if session is None:
                self._send_json(200, {"ok": True, "rerun_of": comp.id,
                                      "competition": competition.public_competition_payload(
                                          self.store, new)})
                return
            self._redirect(f"/admin/competitions/{new.id}")
            return
        if action == "warm":
            if comp.status == "ended":
                message = "Only a draft or live competition can pre-deploy boxes."
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id, error=message)
                return
            try:
                count = int(form.get("count", "0"))
            except (TypeError, ValueError):
                count = 0
            result = claims.start_warm(self.store, comp, count)
            if result.get("status") == "error":
                message = result.get("error") or "Could not start pre-deploy."
                if session is None:
                    self._send_json(400, {"error": message})
                else:
                    self._render_admin_competition(
                        session, comp.id,
                        error="" if result.get("blocked") else message)
                return
            self.store.add_audit(actor, "competition_warm", comp.id,
                                 details_json=json.dumps(
                                     {"requested": count,
                                      "status": result.get("status")}),
                                 remote_addr=self.client_address[0] if self.client_address else None)
            if session is None:
                self._send_json(200, result)
                return
            self._redirect(f"/admin/competitions/{comp.id}")
            return
        if action == "pool":
            pool = str(form.get("pool_code", "")).strip().upper()
            if pool:
                message = ("Pools are provisioned per competition; only "
                           "clearing a pinned pool is supported.")
                if session is None:
                    self._send_json(400, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id, error=message)
                return
            self.store.update_competition(comp.id, workshop_pool_code=None,
                                          workshop_pool_name=None)
            for s_name, _code, _pname in self.store.list_competition_pools(comp.id):
                self.store.pin_competition_pool(comp.id, s_name, None, None)
            comp = self.store.get_competition(comp.id)
            back = f"{self._public_base()}/c/{comp.slug}/join/success"
            claimed = 0
            for p in self.store.list_players(comp.id):
                slots = self.store.list_run_slots(p.player_id)
                needs_claim = (
                    any(not s.box_id and not s.claim_url for s in slots)
                    if slots else (p.status == "invited" and not p.box_id and not p.claim_url)
                )
                if p.status in ("invited", "running") and needs_claim:
                    if any(r.get("ok") for r in
                           claims.start_seat(self.store, comp, p,
                                             back_url=back)):
                        claimed += 1
            self.store.add_audit(actor, "competition_pool", comp.id,
                                 details_json=json.dumps(
                                     {"pool": None, "claims_started": claimed}),
                                 remote_addr=self.client_address[0] if self.client_address else None)
            message = "Workshop pool cleared; a dedicated pool is provisioned at the next claim."
            if claimed:
                message += f" Started {claimed} VM claim(s)."
            if session is None:
                self._send_json(200, {"ok": True, "pool": None,
                                      "claims_started": claimed})
                return
            self._redirect(f"/admin/competitions/{comp.id}?msg={message.replace(' ', '+')}")
            return
        if action == "delete":
            if comp.status != "ended":
                message = "Only ended competitions can be removed; end it first."
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id, error=message)
                return
            # Release every VM this competition handed out: a delete must not leak
            # legacy pins' VMs.
            base, _secret = claims.config()
            released = 0
            if base:
                for p in self.store.list_players(comp.id):
                    uids = set()
                    if p.claim_uid:
                        uids.add(p.claim_uid)
                    for s in self.store.list_run_slots(p.player_id):
                        if s.claim_uid:
                            uids.add(s.claim_uid)
                    for uid in uids:
                        try:
                            workshop.release_vm(base, uid)
                            released += 1
                        except workshop.WorkshopError:
                            pass
            pool_stats = claims.cleanup_pool(self.store, comp)
            if not self.store.delete_competition(comp.id):
                message = "The competition could not be removed; reload and retry."
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id, error=message)
                return
            self.store.add_audit(actor, "competition_delete", comp.id,
                                 details_json=json.dumps(
                                     {"slug": comp.slug,
                                      "released_vms": released,
                                      "pool": pool_stats}),
                                 remote_addr=self.client_address[0] if self.client_address else None)
            if session is None:
                self._send_json(200, {"ok": True, "deleted": comp.id,
                                      "released_vms": released,
                                      "pool": pool_stats})
                return
            self._redirect("/admin")
            return
        if action == "start":
            lineup = self.store.get_competition_scenarios(comp.id) or [
                (comp.scenario_name, comp.scenario_version)
            ]
            for s_name, s_ver in lineup:
                current = scenario_mod.current_box_scenario(s_name)
                if current is not None and s_ver != current[0]:
                    message = (f"Scenario {s_name} v{s_ver} "
                               f"is not current (engine has v{current[0]}). There is no "
                               f"migrate step: discard this competition and create it "
                               f"again from the current scenario (New competition on the "
                               f"admin console at /admin), then start that one.")
                    if session is None:
                        self._send_json(409, {"error": message})
                    else:
                        self._send_html(409, web.error_page(
                            409, "Scenario version moved on", message,
                            f"/admin/competitions/{comp.id}", admin=True))
                    return
            # A start that changes nothing must not answer ok: an ended or already
            # live competition stays where it was, and the operator is told.
            if comp.status != "draft":
                message = (f"Only a draft competition can be started; this one "
                           f"is {comp.status}.")
                self.store.add_audit(
                    actor, "competition_start_refused", comp.id,
                    details_json=json.dumps({"status": comp.status,
                                             "refused": True}),
                    remote_addr=self.client_address[0] if self.client_address else None)
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._send_html(409, web.error_page(
                        409, "Cannot start", message,
                        f"/admin/competitions/{comp.id}", admin=True))
                return
            # A competition whose pinned pool clones the wrong ranked template must
            # not open; portal absence is deliberately not a start blocker.
            blocker = claims.start_template_blocker(self.store, comp)
            if blocker:
                self.store.add_audit(
                    actor, "competition_start_blocked", comp.id,
                    details_json=json.dumps({"reason": blocker[:300]}),
                    remote_addr=self.client_address[0]
                    if self.client_address else None)
                if session is None:
                    self._send_json(409, {"error": blocker})
                else:
                    self._send_html(409, web.error_page(
                        409, "Cannot start", blocker,
                        f"/admin/competitions/{comp.id}", admin=True))
                return
            self.store.start_competition(comp.id)
            if (comp.scheduled_end_at is not None
                    and comp.scheduled_end_at <= time.time()):
                self.store.update_competition(comp.id, scheduled_end_at=None)
                self.store.add_audit(
                    actor, "competition_schedule_end_cleared", comp.id,
                    details_json=json.dumps({
                        "scheduled_end_at": comp.scheduled_end_at,
                        "reason": "start after the scheduled end had passed"}),
                    remote_addr=self.client_address[0]
                    if self.client_address else None)
                if session is None:
                    self._send_json(200, {
                        "ok": True, "action": "start",
                        "scheduled_end_cleared": True,
                        "competition": competition.public_competition_payload(
                            self.store, self.store.get_competition(comp.id))})
                    return
                self._redirect(f"/admin/competitions/{comp.id}?msg="
                               + quote("Competition started. Its scheduled end "
                                       "had already passed and was cleared."))
                return
        elif action == "end":
            self.store.end_competition(comp.id)
            claims.cleanup_pool(self.store, self.store.get_competition(comp.id))
        elif action == "toggle-auto-end":
            if comp.status not in ("draft", "live"):
                message = (f"Auto-end can only be changed for a draft or live "
                           f"competition; this one is {comp.status}.")
                self.store.add_audit(
                    actor, "competition_toggle_auto_end_refused", comp.id,
                    details_json=json.dumps({"status": comp.status,
                                             "refused": True}),
                    remote_addr=self.client_address[0] if self.client_address else None)
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._send_html(409, web.error_page(
                        409, "Cannot change auto-end", message,
                        f"/admin/competitions/{comp.id}", admin=True))
                return
            self.store.update_competition(comp.id, auto_end=not comp.auto_end)
        elif action in ("close-join", "open-join"):
            if comp.status != "live":
                message = (f"Joins can only be changed while the competition is "
                           f"live; this one is {comp.status}.")
                self.store.add_audit(
                    actor, f"competition_{action}_refused", comp.id,
                    details_json=json.dumps({"status": comp.status,
                                             "refused": True}),
                    remote_addr=self.client_address[0] if self.client_address else None)
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._send_html(409, web.error_page(
                        409, "Cannot change joins", message,
                        f"/admin/competitions/{comp.id}", admin=True))
                return
            self.store.set_join_open(comp.id, action == "open-join")
        else:
            self._send_json(400, {"error": f"unknown competition action: {action}"})
            return
        self.store.add_audit(actor, f"competition_{action}", comp.id,
                             remote_addr=self.client_address[0] if self.client_address else None)
        if session is None:
            self._send_json(200, {"ok": True, "action": action,
                                  "competition": competition.public_competition_payload(
                                      self.store, self.store.get_competition(comp.id))})
            return
        self._redirect(f"/admin/competitions/{comp.id}")

    def _handle_admin_player_action(self, player_id: str, action: str) -> None:
        ok, actor, session, _via = self._admin_actor()
        if not ok:
            self._send_json(403, {"error": "admin authentication required"})
            return
        try:
            form = self._read_form()
        except Exception:
            form = {}
        if not self._check_csrf(session, form):
            self._send_json(403, {"error": "invalid CSRF token"})
            return
        player = self.store.get_player(player_id)
        if player is None:
            self._send_html(404, web.error_page(
                404, "Player not found",
                "They may have been removed from the competition.", "/admin",
                admin=True))
            return
        comp = self.store.get_competition(player.competition_id)
        slots = self.store.list_run_slots(player.player_id)
        has_any_bound = bool(player.box_id or any(s.box_id for s in slots))
        has_unbound_slot = (
            any(not s.box_id for s in slots)
            if slots else (player.status == "invited" and not player.box_id)
        )
        if action == "reissue":
            if player.status not in ("invited", "running") or not has_unbound_slot:
                self._send_json(409, {"error": "reissue is only for players without a bound box"})
                return
            if not has_any_bound:
                self.store.update_player(
                    player.player_id, status="invited", box_id=None)
            try:
                code = claims.mint_join_code(self.store, player,
                                             self.server_secret,
                                             time.time() + 1800)
            except RuntimeError as exc:
                self._send_html(500, web.error_page(
                    500, "Could not reissue a code", str(exc),
                    f"/admin/competitions/{comp.id}" if comp else "/admin",
                    admin=True))
                return
            base, secret = claims.config()
            if comp and base and secret:
                uids = []
                if slots:
                    uids = [s.claim_uid for s in slots if s.claim_uid and not s.box_id]
                elif player.claim_uid:
                    uids = [player.claim_uid]
                for uid in uids:
                    try:
                        workshop.push_prebind(
                            base, uid, code, secret=secret,
                            back_url=f"{self._public_base()}/c/{comp.slug}/join/success")
                    except workshop.WorkshopError:
                        pass
            self.store.add_audit(actor, "player_reissue", comp.id if comp else None,
                                 player.player_id, json.dumps({"code": code}))
            if session is None:
                self._send_json(200, {"ok": True, "player_id": player.player_id,
                                      "join_code": code})
                return
            if self.flash_store is not None and comp:
                self.flash_store.put(session.session_hash, comp.id,
                                     f"Reissued code for "
                                     f"{player.display_name}: {code}")
            self._redirect(f"/admin/competitions/{comp.id}" if comp else "/admin")
            return
        if action == "retry-claim":
            if player.status not in ("invited", "running") or not has_unbound_slot:
                self._send_json(409, {"error": "only an unbound slot can claim a VM"})
                return
            back = (f"{self._public_base()}/c/{comp.slug}/join/success"
                    if comp else "")
            if slots and len(slots) > 1:
                results = [
                    claims.reclaim(self.store, comp, player, back_url=back, slot=s)
                    for s in slots if not s.box_id
                ]
                result = results[0] if len(results) == 1 else {
                    "ok": all(r.get("ok") for r in results),
                    "slots": results,
                }
            else:
                result = claims.reclaim(self.store, comp, player, back_url=back)
            self.store.add_audit(actor, "player_retry_claim",
                                 comp.id if comp else None, player.player_id,
                                 details_json=json.dumps(
                                     {"ok": bool(result.get("ok")),
                                      "error": result.get("error")}))
            if session is None:
                self._send_json(200 if result.get("ok") else 502, result)
                return
            self._redirect(f"/admin/competitions/{comp.id}" if comp else "/admin")
            return
        released = False
        if action == "disqualify":
            if not has_any_bound:
                self._send_json(409, {"error": "disqualify needs a run to "
                                               "keep -- this seat has no box "
                                               "yet; remove it instead"})
                return
            self.store.set_player_status(player.player_id, "disqualified")
        elif action == "reinstate":
            if player.status != "disqualified":
                self._send_json(409, {"error": "only a disqualified player "
                                               "can be reinstated"})
                return
            # Restore the status the seat actually had before the DQ; a blind
            # "running" once resurrected a never-ran seat with a NULL clock.
            if player.finished_at is not None:
                prior = "finished"
            elif has_any_bound and player.started_at is not None:
                prior = "running"
            else:
                prior = "invited"
            self.store.set_player_status(player.player_id, prior)
        elif action == "remove":
            self.store.remove_player(player.player_id)
        elif action == "release_box":
            releasable_uids = []
            if slots:
                releasable_uids = [
                    s.claim_uid for s in slots
                    if s.box_id and s.claim_uid and not s.box_released_at
                ]
            if not releasable_uids and player.box_id and player.claim_uid and not player.box_released_at:
                releasable_uids = [player.claim_uid]
            if not releasable_uids:
                self._send_json(409, {"error": "no bound box to release"})
                return
            base, _secret = claims.config()
            if not base:
                self._send_json(409, {"error": "no workshop portal configured"})
                return
            for uid in dict.fromkeys(releasable_uids):
                try:
                    workshop.release_vm(base, uid)
                except workshop.WorkshopError:
                    self._send_json(502, {"error": "the portal did not accept the "
                                                   "release; try again"})
                    return
            self.store.release_player_box(player.player_id)
            released = True
        else:
            self._send_json(400, {"error": f"unknown player action: {action}"})
            return
        # §7.1: disqualification is a board exclusion, not an eviction -- the
        # DQ'd player keeps VM, clock and check-ins; nothing is released here.
        if action == "remove":
            base, _secret = claims.config()
            if base:
                uids = set()
                if player.claim_uid:
                    uids.add(player.claim_uid)
                for s in slots:
                    if s.claim_uid:
                        uids.add(s.claim_uid)
                for uid in uids:
                    try:
                        workshop.release_vm(base, uid)
                        released = True
                    except workshop.WorkshopError:
                        pass
        self.store.add_audit(actor, f"player_{action}",
                             comp.id if comp else None, player.player_id,
                             details_json=json.dumps({
                                 "released_vm": released,
                                 "keeps_playing": action == "disqualify"}))
        if session is None:
            self._send_json(200, {"ok": True, "action": action})
            return
        self._redirect(f"/admin/competitions/{comp.id}" if comp else "/admin")

