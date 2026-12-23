"""Admin dashboard, competition management, and player management routes."""
import dataclasses
import hmac
import json
import re
import time
from typing import Optional
from urllib.parse import quote

from common.scenario_record import validate_pool_spec
from engine import admin_operations, auth, claims, competition, scenario as scenario_mod, web, workshop
from engine import pools, template_verify, warmer

# A ``back`` form field may only name a same-origin absolute path.  Raw CR/LF
# would split the Location header (response splitting); a backslash lets
# browsers read /\host as //host (open redirect); // is protocol-relative;
# and % is excluded because the form decoder has already decoded once -- a
# remaining % means double-encoding, which has no legitimate use here.
_SAFE_BACK_RE = re.compile(r"^/(?![/\\])[A-Za-z0-9._~!$&'()*+,;=:@/?#-]*$")


def _safe_back(value, default: str = "/admin") -> str:
    if not isinstance(value, str) or not _SAFE_BACK_RE.match(value):
        return default
    return value


class AdminRoutesMixin:
    """Admin-authenticated HTML and mutation routes."""

    def _admin_competition_payload(self, comp, *, include_hidden=True) -> dict:
        """Admin view of one competition. ``leaderboard_hidden`` conceals the
        board on the *player* site; it is never an operator blinder, so the
        board comes back in full unless a caller explicitly mirrors the public
        view with ``include_hidden=False``."""
        payload = competition.leaderboard_payload(self.store, comp, include_hidden=include_hidden)
        payload["competition"].update({
            "auto_end": comp.auto_end, "max_team_members": comp.max_team_members,
            "stale_live": competition.stale_live_reason(self.store, comp),
            "scenarios": [{"name": name, "version": version} for name, version in
                          pools.lineup_of(self.store, comp)],
        })
        members = self.store.team_members_by_competition(comp.id)
        slots = self.store.list_run_slots_for_competition(comp.id)
        payload["players"] = [
            {"player_id": p.player_id, "name": p.display_name, "status": p.status,
             "box_id": p.box_id, "joined_at": p.joined_at, "started_at": p.started_at,
             "ends_at": p.ends_at, "claim_url": p.claim_url,
             "members": [{"handle": handle, "added_at": added}
                         for handle, added in members.get(p.player_id, [])],
             "slots": [
                 {"scenario_name": slot.scenario_name, "box_id": slot.box_id,
                  "status": slot.status, "released_at": slot.box_released_at,
                  "claim_url": slot.claim_url, "claim_error": slot.claim_error}
                 for slot in slots.get(p.player_id, [])
             ]}
            for p in self.store.list_players(comp.id) if p.status != "removed"
        ]
        return payload

    def _handle_admin_inspection(self, path: str, query: dict) -> None:
        ok, _actor, _session, _via = self._admin_actor()
        if not ok:
            self._send_json(403, {"error": "admin authentication required"})
            return
        if path == "/admin/api/scenarios":
            self._send_json(200, {"scenarios": [
                {"name": name, "version": version}
                for name, version, _path in scenario_mod.list_box_scenarios()
            ]})
            return
        if path == "/admin/api/audit":
            try:
                limit = max(1, min(int(query.get("limit", ["25"])[0]), self._AUDIT_LIMIT_MAX))
            except ValueError:
                self._send_json(400, {"error": "limit must be an integer"})
                return
            wanted = query.get("competition", [""])[0]
            comp = self.store.get_competition_by_slug(wanted) if wanted else None
            rows = self.store.list_audit(limit=self._AUDIT_FILTER_SCAN if wanted else limit)
            if wanted:
                keep = comp.id if comp else wanted
                rows = [row for row in rows if row.competition_id == keep][:limit]
            entries = []
            for row in rows:
                entry = dataclasses.asdict(row)
                raw = entry.pop("details_json")
                try:
                    details = json.loads(raw) if raw else None
                except ValueError:
                    details = None
                # Older audit rows can contain plaintext join codes.
                if row.action == "player_reissue" and isinstance(details, dict):
                    details.pop("code", None)
                entry["details"] = details
                entries.append(entry)
            self._send_json(200, {"entries": entries})
            return
        operation_id = path.removeprefix("/admin/api/operations/")
        result = admin_operations.operation_status(self.store, operation_id)
        if result:
            self._send_json(200, result)
        else:
            self._send_json(404, {"error": "operation not found"})

    def _handle_admin_operation_submission(self, path: str) -> None:
        ok, actor, session, _via = self._admin_actor()
        if not ok or session is not None:
            self._send_json(403, {"error": "admin header authentication required"})
            return
        remote_addr = self.client_address[0] if self.client_address else None
        try:
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
            if path == "/admin/api/operations/deploy":
                result = admin_operations.deploy(self.store, body, actor, remote_addr)
            else:
                competition_id = body.get("competition_id")
                if not isinstance(competition_id, str) or not competition_id:
                    raise ValueError("competition_id is required")
                result = admin_operations.teardown(self.store, competition_id, actor, remote_addr)
        except admin_operations.OperationConflict as exc:
            self._send_json(409, {"error": str(exc)})
            return
        except (ValueError, TypeError, KeyError) as exc:
            self._send_json(400, {"error": str(exc)})
            return
        if result is None:
            self._send_json(404, {"error": "competition not found"})
        else:
            self._send_json(202 if result["status"] == "pending" else 200, result)

    def _render_admin_dashboard(self, session) -> None:
        comps = self.store.list_competitions()
        counts_map = self.store.count_players_by_competition()
        counts = {c.id: counts_map.get(c.id, 0) for c in comps}
        pool_warn = {}
        for comp in comps:
            if comp.status == "ended":
                continue
            warnings = []
            if pools.predeploy_blocker(self.store, comp, check_pin=False):
                warnings.append(pools.POOL_SOURCE_MISSING_SHORT)
            stale = competition.stale_live_reason(self.store, comp)
            if stale:
                warnings.append(stale)
            if warnings:
                pool_warn[comp.id] = "; ".join(warnings)
        self._send_html(200, web.admin_dashboard_page(
            comps, counts, session.csrf_token, pool_warn=pool_warn,
            pool_counts=pools.portal_pool_counts()))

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
        board = competition.leaderboard_payload(self.store, comp,
                                                include_hidden=True)
        players = self.store.list_players(comp.id)
        pool = pools.live_pool_status(comp, self.store)
        pool_info = (pools.pool_details(self.store, comp)
                     if tab in ("boxes", "all") else None)
        self._send_html(200, web.admin_competition_page(
            comp, board, players, session.csrf_token, msg, error,
            warm=warmer.warm_status(comp.id),
            team_members=self.store.team_members_by_competition(comp.id),
            slots_by_player=self.store.list_run_slots_for_competition(comp.id),
            lineup=[name for name, _version in
                    (self.store.get_competition_scenarios(comp.id) or
                     [(comp.scenario_name, comp.scenario_version)])],
            pool=pool,
            pool_details=pool_info,
            predeploy_warn=pools.predeploy_blocker(
                self.store, comp, pool=pool) or "",
            stale_warn=competition.stale_live_reason(self.store, comp) or "",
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
            self._render_login_page("This form expired. Reload and try again.",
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
        # A stale form must not start a competition on an outdated scenario version.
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
            if session is None and self.headers.get("Accept") == "application/json":
                self._send_json(200, {"ok": True, "hidden": hidden})
                return
            back = _safe_back(str(form.get("back", "")))
            self._redirect(back)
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
            scheduled_moved_to = res["scheduled_moved_to"]
            if session is None:
                self._send_json(200, {"ok": True, **report})
                return
            note = (f"Extended {len(report['extended'])} run(s) by "
                    f"{minutes} min.")
            resumed = len(report["resumed"])
            if resumed:
                note += f" {resumed} finished run(s) resumed."
            if scheduled_moved_to is not None:
                note += (f" Scheduled end moved to "
                         f"{competition.format_scheduled_end(scheduled_moved_to)}.")
            self._redirect(f"/admin/competitions/{comp.id}?msg="
                           + note.replace(" ", "+"))
            return
        if action in ("pause", "resume"):
            # Competition-wide freeze + portal VM cut (or its reverse). The
            # engine freeze is applied before the portal is touched, so a
            # portal failure leaves the event safely unscored and retrying.
            comp = self.store.get_competition(comp_id)
            remote = self.client_address[0] if self.client_address else None
            try:
                if action == "pause":
                    res = competition.pause_competition(
                        self.store, comp, actor=actor, remote_addr=remote)
                else:
                    res = competition.resume_competition(
                        self.store, comp, actor=actor, remote_addr=remote)
            except competition.PauseRefused as exc:
                message = str(exc)
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id,
                                                   error=message)
                return
            if session is None:
                self._send_json(200, res)
                return
            if action == "pause":
                if res.get("state") == "paused":
                    note = "Competition paused: scoring frozen and all pool VMs cut."
                else:
                    note = ("Competition paused, but the VM cut is incomplete: "
                            + (res.get("cut", {}).get("error") or "portal retry pending"))
            else:
                if res.get("ok"):
                    note = (f"Competition resumed; gave back "
                            f"{int(res.get('paused_s', 0))}s of paused time.")
                else:
                    note = ("Resume requested, but the VM restore is incomplete: "
                            + (res.get("cut", {}).get("error") or "portal retry pending"))
            self._redirect(f"/admin/competitions/{comp.id}?msg="
                           + note.replace(" ", "+"))
            return
        if action == "schedule-end":
            if comp.paused_at is not None:
                message = ("This competition is paused; resume it before "
                           "setting a scheduled end.")
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id,
                                                   error=message)
                return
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
                try:
                    competition.schedule_end(self.store, comp, None)
                except competition.ScheduleRefused as exc:
                    if session is None:
                        self._send_json(409, {"error": str(exc)})
                    else:
                        self._render_admin_competition(session, comp.id,
                                                       error=str(exc))
                    return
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
            # Check every lineup entry against the committed scenario version.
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
            result = warmer.start_warm(self.store, comp, count)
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
            if comp.status == "ended":
                message = "Cannot modify the pool of an ended competition."
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id,
                                                   error=message, tab="boxes")
                return
            lineup = pools.lineup_of(self.store, comp)
            versions = dict(lineup)
            multi = len(lineup) > 1
            raw_scen = str(form.get("scenario_name", "")).strip()
            if raw_scen and raw_scen not in versions:
                message = f"Scenario {raw_scen!r} is not in this competition."
                if session is None:
                    self._send_json(400, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id,
                                                   error=message, tab="boxes")
                return
            target_scen = raw_scen or comp.scenario_name
            mode = str(form.get("mode", "")).strip().lower()
            pool_code = str(form.get("pool_code", "")).strip().upper()
            if not pool_code:
                pool_code = str(form.get("pool_code_manual", "")).strip().upper()
            if not mode:
                mode = "pin" if pool_code else "clear"
            remote = self.client_address[0] if self.client_address else None

            if mode == "pin":
                try:
                    res = pools.pin_existing_pool(
                        self.store, comp, target_scen, pool_code)
                except (ValueError, workshop.WorkshopError) as exc:
                    message = str(exc)
                    if session is None:
                        status_code = 502 if isinstance(exc, workshop.WorkshopError) else 400
                        self._send_json(status_code, {"error": message})
                    else:
                        self._render_admin_competition(
                            session, comp.id, error=message, tab="boxes")
                    return
                self.store.add_audit(
                    actor, "competition_pool", comp.id,
                    details_json=json.dumps({
                        "pool": res["pool_code"],
                        "pool_name": res["pool_name"],
                        "scenario": target_scen,
                        "source": "admin_pinned",
                    }),
                    remote_addr=remote)
                message = (f"Pinned {target_scen} to workshop pool "
                           f"{res['pool_name']} ({res['pool_code']}). "
                           "This external pool will not be deleted when the "
                           "competition ends.")
                if res.get("template_mismatch"):
                    message += f" Warning: {res['template_mismatch']}."
                if session is None:
                    self._send_json(200, {"ok": True, **res})
                    return
                self._redirect(f"/admin/competitions/{comp.id}?msg={quote(message)}")
                return

            if mode == "override":
                base_eff = pools.effective_pool_spec(
                    self.store, comp, target_scen,
                    versions.get(target_scen, comp.scenario_version)) or {}
                spec = {}
                raw_vmid = str(form.get("template_vm_id", "")).strip()
                try:
                    spec["template_vm_id"] = int(raw_vmid)
                except ValueError:
                    message = "Template VMID must be a positive integer."
                    if session is None:
                        self._send_json(400, {"error": message})
                    else:
                        self._render_admin_competition(
                            session, comp.id, error=message, tab="boxes")
                    return
                access = str(form.get("template_vm_access_method", "")).strip().lower()
                if access:
                    spec["template_vm_access_method"] = access
                elif base_eff.get("template_vm_access_method"):
                    spec["template_vm_access_method"] = base_eff["template_vm_access_method"]
                user = str(form.get("template_vm_username", "")).strip()
                if user:
                    spec["template_vm_username"] = user
                elif base_eff.get("template_vm_username"):
                    spec["template_vm_username"] = base_eff["template_vm_username"]
                pw = str(form.get("template_vm_password", ""))
                if pw.strip():
                    spec["template_vm_password"] = pw
                elif base_eff.get("template_vm_password"):
                    spec["template_vm_password"] = base_eff["template_vm_password"]
                for int_key in ("vm_count", "guac_link_ttl_seconds"):
                    raw_val = str(form.get(int_key, "")).strip()
                    if raw_val:
                        try:
                            spec[int_key] = int(raw_val)
                        except ValueError:
                            message = f"{int_key} must be an integer."
                            if session is None:
                                self._send_json(400, {"error": message})
                            else:
                                self._render_admin_competition(
                                    session, comp.id, error=message, tab="boxes")
                            return
                    elif int_key in base_eff:
                        spec[int_key] = base_eff[int_key]
                group = str(form.get("group", "")).strip()
                if group:
                    spec["group"] = group
                elif base_eff.get("group"):
                    spec["group"] = base_eff["group"]
                for bool_key in ("dispenser", "private"):
                    if bool_key in base_eff:
                        spec[bool_key] = base_eff[bool_key]
                errors = validate_pool_spec(spec, allow_env_placeholders=False)
                if errors:
                    message = "; ".join(errors[:4])
                    if session is None:
                        self._send_json(400, {"error": message, "details": errors})
                    else:
                        self._render_admin_competition(
                            session, comp.id, error=message, tab="boxes")
                    return
                if template_verify.gate_mode() == "enforce":
                    problem = template_verify.verification_problem(
                        spec.get("template_vm_id"), target_scen,
                        versions.get(target_scen, comp.scenario_version))
                    if problem:
                        message = (f"Template verification failed: {problem}. "
                                   "Verify/rebuild the template and record it "
                                   "in the local template registry first.")
                        if session is None:
                            self._send_json(409, {"error": message})
                        else:
                            self._render_admin_competition(
                                session, comp.id, error=message, tab="boxes")
                        return
                self.store.set_competition_pool_spec(comp.id, target_scen, spec)
                cleared_pin = False
                if str(form.get("reprovision", "")).strip().lower() in ("1", "on", "true"):
                    cleared_pin = pools.retire_pool(self.store, comp, target_scen)
                audit_detail = {
                    k: v for k, v in spec.items() if k != "template_vm_password"
                }
                audit_detail["scenario"] = target_scen
                audit_detail["cleared_pin"] = cleared_pin
                self.store.add_audit(
                    actor, "competition_pool_override", comp.id,
                    details_json=json.dumps(audit_detail),
                    remote_addr=remote)
                message = (f"Saved pool config override for {target_scen} "
                           f"(template VMID {spec['template_vm_id']}).")
                if cleared_pin:
                    message += (" Cleared the pinned pool so the next claim "
                                "or pre-deploy provisions from the new config.")
                if session is None:
                    self._send_json(200, {
                        "ok": True,
                        "scenario": target_scen,
                        "cleared_pin": cleared_pin,
                        "spec": {k: v for k, v in spec.items()
                                 if k != "template_vm_password"},
                    })
                    return
                self._redirect(f"/admin/competitions/{comp.id}?msg={quote(message)}")
                return

            if mode == "reset_override":
                self.store.set_competition_pool_spec(comp.id, target_scen, None)
                self.store.add_audit(
                    actor, "competition_pool_override", comp.id,
                    details_json=json.dumps({"scenario": target_scen, "reset": True}),
                    remote_addr=remote)
                message = f"Reset pool config override for {target_scen} to scenario defaults."
                if session is None:
                    self._send_json(200, {"ok": True, "scenario": target_scen, "reset": True})
                    return
                self._redirect(f"/admin/competitions/{comp.id}?msg={quote(message)}")
                return

            if mode != "clear":
                message = f"Unknown pool action mode: {mode!r}"
                if session is None:
                    self._send_json(400, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id,
                                                   error=message, tab="boxes")
                return

            for s_name in ([raw_scen] if raw_scen else versions):
                if not pools.retire_pool(self.store, comp, s_name):
                    self._send_json(409, {"error": "pool changes are unavailable during cleanup"})
                    return
            comp = self.store.get_competition(comp.id)
            back = pools._back_url(comp, self._public_base())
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
                                     {"pool": None,
                                      **({"scenario": raw_scen} if raw_scen else {}),
                                      "claims_started": claimed}),
                                 remote_addr=remote)
            message = "Workshop pool cleared; a dedicated pool is provisioned at the next claim."
            if claimed:
                message += f" Started {claimed} VM claim(s)."
            if session is None:
                self._send_json(200, {"ok": True, "pool": None,
                                      "claims_started": claimed})
                return
            self._redirect(f"/admin/competitions/{comp.id}?msg={quote(message)}")
            return
        if action == "delete":
            if comp.status != "ended":
                message = "Only ended competitions can be removed; end it first."
                if session is None:
                    self._send_json(409, {"error": message})
                else:
                    self._render_admin_competition(session, comp.id, error=message)
                return
            pool_stats = pools.cleanup_pool(self.store, comp)
            released = pool_stats["released"]
            if pool_stats["destroy_pending"] or self.store.has_pool_cleanup(comp.id):
                message = "VM cleanup is still pending. The competition can be removed after cleanup."
                if session is None:
                    self._send_json(409, {"error": message, "pool": pool_stats})
                else:
                    self._render_admin_competition(session, comp.id, error=message)
                return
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
        remote_addr = self.client_address[0] if self.client_address else None
        if action == "start":
            cleared, title, error = admin_operations.start_competition(
                self.store, comp, actor, remote_addr)
            if error:
                if session is None:
                    self._send_json(409, {"error": error})
                else:
                    self._send_html(409, web.error_page(
                        409, title, error, f"/admin/competitions/{comp.id}", admin=True))
            elif session is None:
                response = {"ok": True, "action": action, "competition":
                            competition.public_competition_payload(
                                self.store, self.store.get_competition(comp.id))}
                if cleared:
                    response["scheduled_end_cleared"] = True
                self._send_json(200, response)
            elif cleared:
                self._redirect(f"/admin/competitions/{comp.id}?msg="
                               + quote("Competition started. Its scheduled end "
                                       "had already passed and was cleared."))
            else:
                self._redirect(f"/admin/competitions/{comp.id}")
            return
        if action == "end":
            changed = admin_operations.end_competition(
                self.store, comp.id, actor, remote_addr)
            if changed:
                pool = pools.cleanup_pool(
                    self.store, self.store.get_competition(comp.id))
                if pool["destroy_pending"]:
                    self.store.add_audit(
                        "system", "competition_pool_cleanup_pending", comp.id)
                cleanup_pending = pool["destroy_pending"]
            else:
                # The store transition already ended this competition.  Repeating
                # End must not duplicate cleanup or its audit trail.
                cleanup_pending = False
            if session is None:
                self._send_json(200, {
                    "ok": True, "action": action, "cleanup_pending": cleanup_pending,
                    "competition": competition.public_competition_payload(
                        self.store, self.store.get_competition(comp.id)),
                })
            else:
                self._redirect(f"/admin/competitions/{comp.id}")
            return
        if action == "toggle-auto-end":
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
            enabled = form.get("enabled")
            if "enabled" in form and type(enabled) is not bool:
                self._send_json(400, {"error": "enabled must be a boolean"})
                return
            with self.store.atomic():
                current = self.store.get_competition(comp.id)
                if current is None or current.status not in ("draft", "live"):
                    self._send_json(409, {"error": "Competition is no longer draft or live."})
                    return
                self.store.update_competition(
                    comp.id, auto_end=enabled if enabled is not None else not current.auto_end)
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
        remote_addr = self.client_address[0] if self.client_address else None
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
            any(not s.box_id and not s.box_released_at for s in slots)
            if slots else (player.status == "invited" and not player.box_id)
        )
        if action == "recover-seat":
            if not competition.is_active_player(player, comp):
                self._send_json(409, {"error": "this seat is no longer active"})
                return
            code = claims.seat_recovery_code(self.server_secret, player_id)
            self.store.add_audit(actor, "player_recovery_code", comp.id, player_id,
                                 remote_addr=remote_addr)
            if session is None:
                self._send_json(200, {"recovery_code": code})
            else:
                if self.flash_store is not None:
                    self.flash_store.put(session.session_hash, comp.id,
                                         f"Seat recovery code for {player.display_name}: {code}")
                self._redirect(f"/admin/competitions/{comp.id}/teams")
            return
        if action == "reissue":
            # Serialize mint + prebind for a seat and revalidate its state in the
            # same transaction.  Two stale Reissue requests must not leave the
            # database with one code while the portal has another.
            with pools._player_lock(player.player_id):
                with self.store.atomic():
                    player = self.store.get_player(player_id)
                    if player is None:
                        self._send_html(404, web.error_page(
                            404, "Player not found",
                            "They may have been removed from the competition.",
                            "/admin", admin=True))
                        return
                    comp = self.store.get_competition(player.competition_id)
                    slots = self.store.list_run_slots(player.player_id)
                    has_any_bound = bool(
                        player.box_id or any(s.box_id for s in slots))
                    has_unbound_slot = (
                        any(not s.box_id and not s.box_released_at
                            for s in slots)
                        if slots else
                        (player.status == "invited" and not player.box_id))
                    if (player.status not in ("invited", "running")
                            or not has_unbound_slot):
                        self._send_json(
                            409, {"error": "reissue is only for players without a bound box"})
                        return
                    if not has_any_bound:
                        self.store.update_player(
                            player.player_id, status="invited", box_id=None)
                    try:
                        code = claims.mint_join_code(
                            self.store, player, self.server_secret,
                            time.time() + 1800)
                    except RuntimeError as exc:
                        self._send_html(500, web.error_page(
                            500, "Could not reissue a code", str(exc),
                            f"/admin/competitions/{comp.id}" if comp else "/admin",
                            admin=True))
                        return
                    self.store.add_audit(
                        actor, "player_reissue", comp.id if comp else None,
                        player.player_id, json.dumps({"code": code}),
                        remote_addr=remote_addr)
                base, secret = pools.config()
                if comp and base and secret:
                    uids = []
                    if slots:
                        uids = [s.claim_uid for s in slots
                                if s.claim_uid and not s.box_id]
                    elif player.claim_uid:
                        uids = [player.claim_uid]
                    for uid in uids:
                        try:
                            workshop.push_prebind(
                                base, uid, code, secret=secret,
                                back_url=pools._back_url(comp, self._public_base()))
                        except workshop.WorkshopError:
                            pass
                if session is None:
                    self._send_json(200, {"ok": True, "player_id": player.player_id,
                                          "join_code": code})
                    return
                if self.flash_store is not None and comp:
                    self.flash_store.put(
                        session.session_hash, comp.id,
                        f"Reissued code for {player.display_name}: {code}")
                self._redirect(f"/admin/competitions/{comp.id}" if comp else "/admin")
                return
        if action == "retry-claim":
            if player.status not in ("invited", "running") or not has_unbound_slot:
                self._send_json(409, {"error": "only an unbound slot can claim a VM"})
                return
            back = (pools._back_url(comp, self._public_base())
                    if comp else "")
            if slots and len(slots) > 1:
                results = [
                    claims.reclaim(self.store, comp, player, back_url=back, slot=s,
                                   expected_url=s.claim_url)
                    for s in slots if not s.box_id and not s.box_released_at
                ]
                result = results[0] if len(results) == 1 else {
                    "ok": all(r.get("ok") for r in results),
                    "slots": results,
                }
            else:
                result = claims.reclaim(self.store, comp, player, back_url=back,
                                        expected_url=player.claim_url)
            self.store.add_audit(actor, "player_retry_claim",
                                 comp.id if comp else None, player.player_id,
                                 details_json=json.dumps(
                                     {"ok": bool(result.get("ok")),
                                      "error": result.get("error")}),
                                 remote_addr=remote_addr)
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
            if not self.store.set_player_status(
                    player.player_id, "disqualified", expected=player.status):
                self._send_json(409, {"error": "player status changed; reload and try again"})
                return

        elif action == "reinstate":
            if player.status != "disqualified":
                self._send_json(409, {"error": "only a disqualified player "
                                               "can be reinstated"})
                return
            # Restore the original status so an unstarted seat keeps its pending join.
            if player.finished_at is not None:
                prior = "finished"
            elif has_any_bound and player.started_at is not None:
                prior = "running"
            else:
                prior = "invited"
            if not self.store.set_player_status(
                    player.player_id, prior, expected="disqualified"):
                self._send_json(409, {"error": "player status changed; reload and try again"})
                return

        elif action == "remove":
            with pools.portal_operation(player.competition_id) as allowed:
                with pools._player_lock(player.player_id):
                    self.store.remove_player(player.player_id)
                if allowed:
                    count, _pending = claims.drain_workshop_releases(
                        self.store, player.competition_id)
                    released = count > 0
        elif action == "release_box":
            with pools.portal_operation(player.competition_id) as allowed:
                count, pending = (claims.release_seat_claims(self.store, player, bound_only=True)
                                  if allowed else (0, True))
            if pending:
                self._send_json(502, {"error": "Some VM releases are pending. Try again.",
                                      "released_vms": count})
                return
            if not count:
                self._send_json(409, {"error": "no bound box to release"})
                return
            released = True
        else:
            self._send_json(400, {"error": f"unknown player action: {action}"})
            return
        self.store.add_audit(actor, f"player_{action}",
                             comp.id if comp else None, player.player_id,
                             details_json=json.dumps({
                                 "released_vm": released,
                                 "keeps_playing": action == "disqualify"}),
                             remote_addr=remote_addr)
        if session is None:
            self._send_json(200, {"ok": True, "action": action})
            return
        self._redirect(f"/admin/competitions/{comp.id}" if comp else "/admin")

