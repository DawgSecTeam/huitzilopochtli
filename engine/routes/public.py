"""Public competition, player, and team HTTP route handlers."""
import hmac
from dataclasses import replace
import json
import os
import threading
import time
from typing import Optional
from urllib.parse import parse_qs, urlsplit

from engine import claims, competition, web, workshop
from engine import pools
from engine.http_support import origin_matches_public_url
from engine.store_records import normalize_name


def _verify_seat_recovery_code(server_secret: bytes, player_id: str,
                               credential: bytes, now: float) -> bool:
    """Verify against one explicit UTC-day window, including its boundary."""
    expected = claims.seat_recovery_code(server_secret, player_id, now=now)
    return hmac.compare_digest(expected.encode("ascii"), credential)


def _form_text(form: dict, key: str) -> str:
    """Return a form value only when it is safe for SQLite and UTF-8 HTML."""
    try:
        value = str(form.get(key, ""))
        value.encode("utf-8")
        return value
    except Exception:
        # JSON decoders can produce lone UTF-16 surrogates.  Treat them like
        # malformed form input rather than letting a later bind or render drop
        # the connection with UnicodeEncodeError.
        return ""


def _check_claims_csrf(server_secret: bytes, player_id: str, token) -> bool:
    """Coerce array-like tokens and turn decoding/comparison errors into a miss."""
    if not token:
        return False
    try:
        return claims.check_csrf(server_secret, player_id, str(token))
    except Exception:
        return False


def _public_console_link(record, player_id: str, scenario_name=None):
    """Return a revision link only while the portal reservation is valid."""
    if claims.claim_url_expired(record):
        return None
    url = (record.get("claim_url") if isinstance(record, dict)
           else record.claim_url)
    return claims.console_link(player_id, url, scenario_name)


class PublicRoutesMixin:
    """Public player-facing routes (join, recover, claim status, team, leave)."""

    def _handle_public_competition(self, path: str, parts) -> None:
        rest = path[len("/c/"):].strip("/").split("/")
        comp = self.store.get_competition_by_slug(rest[0]) if rest else None
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "No competition lives at this address.", "/"))
            return
        is_admin = self._admin_actor()[0]
        if len(rest) == 1:
            data = competition.leaderboard_payload(self.store, comp)
            viewer, viewer_comp = self._current_player()
            if not competition.is_active_player(viewer, viewer_comp):
                viewer_comp = None
            self._send_html(200, web.competition_page(data,
                                                      viewer_comp=viewer_comp,
                                                      admin=is_admin))
            return
        # Portal links already issued with /join/success still open the run.
        if rest[1:] in (["me"], ["join", "success"]):
            player, current = self._current_player()
            if (player is None or current is None or current.id != comp.id
                    or player.status == "removed"):
                self._send_html(404, web.error_page(
                    404, "No player session",
                    "Open the join page to enter this competition.",
                    f"/c/{comp.slug}/join"))
                return
            self._render_player_run(comp, player, parts.query, admin=is_admin)
            return
        if rest[1] == "join":
            player, current = self._current_player()
            if competition.is_active_player(player, current):
                if current.id == comp.id:
                    self._redirect(f"/c/{comp.slug}/me")
                    return
                self._send_html(409, web.join_form_page(
                    comp, blocked_comp=current, admin=is_admin))
                return
            payload = competition.public_competition_payload(self.store, comp)
            notice = ""
            if not payload["can_join"]:
                notice = {"draft": "This competition hasn't started yet.",
                          "ended": "This competition has ended."}.get(comp.status)
                if not notice:
                    if comp.join_open and 0 < comp.max_players <= payload["player_count"]:
                        notice = "This competition is full."
                    else:
                        notice = "Joins are closed."
            self._send_html(200, web.join_form_page(comp, closed_notice=notice,
                                                    admin=is_admin))
            return
        if rest[1] == "display":
            data = competition.leaderboard_payload(self.store, comp)
            self._send_html(200, web.display_page(data))
            return
        if rest[1] == "team" and len(rest) >= 3:
            self._handle_public_team(rest[0], rest[2])
            return
        self._send_html(404, web.error_page(404, "Not found",
                                            "The page you requested does not exist.",
                                            f"/c/{comp.slug}"))

    def _player_box_links(self, comp, player):
        boxes = competition.seat_boxes_view(self.store, comp, player)
        for box in boxes:
            box["claim_url"] = _public_console_link(
                box, player.player_id, box["scenario_name"])
            box.pop("claim_uid", None)
            box.pop("claim_expires_at", None)
        return boxes

    def _render_player_run(self, comp, player, query: str, *, admin: bool) -> None:
        csrf = claims.player_csrf(self.server_secret, player.player_id)
        fragment = parse_qs(query).get("frag", [""])[0]
        boxes = self._player_box_links(comp, player)
        view_player = replace(
            player, claim_url=_public_console_link(player, player.player_id))
        if fragment == "player-boxes":
            # Claim data is written by the claim worker and the sweeper.
            # A browser refresh should never wait on a portal request.
            self._send_html(200, web.player_boxes_panel(comp, view_player, csrf, boxes))
            return

        data = competition.leaderboard_payload(self.store, comp)
        rows = data["leaderboard"]
        if comp.leaderboard_hidden:
            row = competition.player_board_row(self.store, comp, player)
        else:
            row = next((r for r in rows if r["player_id"] == player.player_id), None)
        services = (row.get("services") if row else None) or competition.service_rows(
            self.store, comp, player.box_id, player=player)
        self._send_html(200, web.home_competition_page(
            comp, view_player, row, rows, csrf=csrf,
            player_count=data["competition"]["player_count"],
            services=services, admin=admin, scoring=data["competition"]["scoring"],
            boxes=boxes,
            **self._team_context(comp, player)))

    def _handle_public_me(self) -> None:
        session = self._player_session()
        pid = session[0] if session else None
        player = self.store.get_player(pid) if pid else None
        if player is None:
            self._send_json(404, {"error": "no player session"})
            return
        if player.status == "removed":
            # A removed slot is a tombstone that only exists to free the
            # display name. It is not a session: answering 200 handed a
            # former competitor their identity and the live competition
            # payload after their run was cancelled.
            self._send_json(404, {"error": "no player session"})
            return
        comp = self.store.get_competition(player.competition_id)
        self._send_json(200, {
            "player": {
                "player_id": player.player_id, "name": player.display_name,
                "status": player.status, "box_id": player.box_id,
                "started_at": player.started_at, "ends_at": player.ends_at,
                "claim_url": _public_console_link(player, player.player_id),
                # Teammate sessions share the captain's seat: surface which
                # handle the session holds so a member can tell who they are
                # (wave-2 finding W2L-3). Captain sessions have no handle.
                "handle": self._session_member_handle(player.player_id, session),
                "captain": not session or session[1] is None,
            },
            "competition": competition.public_competition_payload(self.store, comp)
            if comp else None,
        })

    def _handle_claim_status(self, player_id: str) -> None:
        if self._verified_player_id() != player_id and not self._admin_actor()[0]:
            self._send_json(403, {"error": "player session required"})
            return
        player = self.store.get_player(player_id)
        if player is None or player.status == "removed":
            self._send_json(404, {"error": "unknown player"})
            return
        comp = self.store.get_competition(player.competition_id)
        back = (pools._back_url(comp, self._public_base()) if comp else "")
        player = claims.poll(self.store, player)
        for s in self.store.list_run_slots(player_id):
            if s.claim_ticket and not s.box_id and not s.claim_url:
                claims.poll(self.store, player, slot=s)
        claims.rotate_code_if_needed(self.store, player, self.server_secret,
                                     back_url=back)
        player = self.store.get_player(player_id)
        payload = {
            "player_id": player.player_id,
            "name": player.display_name,
            "status": player.status,
            "competition_slug": comp.slug if comp else None,
        }
        payload.update(claims.describe(player))
        payload["claim_url"] = _public_console_link(player, player.player_id)
        if comp is not None:
            boxes = self._player_box_links(comp, player)
            if boxes:
                payload["boxes"] = boxes
        self._send_json(200, payload)

    def _handle_console_open(self, player_id: str, query: str) -> None:
        is_admin = self._admin_actor()[0]
        if (self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none")
                or not origin_matches_public_url(self.headers)
                or (self._verified_player_id() != player_id and not is_admin)):
            self._send_html(403, web.error_page(403, "Player session required", "", "/"))
            return
        if self._rate_limited("console-open"):
            return
        player = self.store.get_player(player_id)
        comp = self.store.get_competition(player.competition_id) if player else None
        if comp is None or comp.status != "live" or player.status == "removed":
            self._send_html(404, web.error_page(404, "VM unavailable", "", "/"))
            return
        back = f"/c/{comp.slug}/me"
        if competition.paused(comp) and not is_admin:
            self._send_html(410, web.error_page(
                410, "Access paused",
                "The organizers have paused this competition. Your VM and "
                "score are safe; access returns when they resume.", back))
            return
        params = parse_qs(query)
        scenario_name = (params.get("scenario") or [comp.scenario_name])[0]
        slot = self.store.get_run_slot(player_id, scenario_name)
        target = slot or (player if scenario_name == comp.scenario_name else None)
        revision = (params.get("claim") or [None])[0]
        link = _public_console_link(target, player_id) if target else None
        if revision and (not link or parse_qs(urlsplit(link).query).get("claim") != [revision]):
            self._send_html(410, web.error_page(410, "This VM link was replaced", "", back))
            return
        end = competition.effective_run_end(comp, player)
        now = time.time()
        access_end = max(player.finished_at or 0.0, end or 0.0) + pools.post_run_grace_s()
        if (target is None or not target.claim_url
                or claims.claim_url_expired(target, now)
                or target.box_released_at is not None
                or target.status in ("releasing", "reclaiming")
                or (comp.scheduled_end_at is not None and now >= comp.scheduled_end_at)
                or (end is not None and now >= access_end)):
            self._send_html(410, web.error_page(410, "VM unavailable", "", back))
            return
        base, secret = pools.config()
        if not base:
            self._send_html(503, web.error_page(503, "Workshop unavailable", "", back))
            return
        try:
            result = workshop.open_vm_wait(
                base, target.claim_uid, secret=secret) if target.claim_uid else {}
        except workshop.WorkshopError as exc:
            # Older Workshop releases supplied a short-lived console URL directly.
            if getattr(exc, "status", None) != 405:
                self._send_html(502, web.error_page(502, "Could not open the VM",
                                                     "Check your VM status and try again.", back))
                return
            result = {}
        url = result.get("url")
        if not url and not urlsplit(target.claim_url).path.startswith("/r/"):
            url = target.claim_url
        current_slot = self.store.get_run_slot(player_id, scenario_name)
        current = current_slot or self.store.get_player(player_id)
        current_comp = self.store.get_competition(comp.id)
        if (not current or current.claim_uid != target.claim_uid
                or current.claim_url != target.claim_url
                or claims.claim_url_expired(current)
                or current.status in ("releasing", "reclaiming") or not current_comp
                or current_comp.status != "live"
                or (self._verified_player_id() != player_id and not is_admin)):
            self._send_html(410, web.error_page(410, "VM unavailable", "", back))
            return
        if not workshop.valid_console_url(base, url):
            self._send_html(502, web.error_page(502, "Could not open the VM", "", back))
            return
        if result.get("joined") is False:
            detail = str(result.get("detail") or
                         "the automatic join did not complete").strip()[:500]
            # The portal's joined flag only describes its own guest-exec
            # window: the box's join POST can succeed engine-side while the
            # portal is still waiting (agent task startup outlasts the
            # window), and the portal then reports failure for a box that is
            # already bound. A bound box has joined by definition -- the flag
            # is an observation, not the binding -- so open the console and
            # leave a warning audit instead of failing the open with a 502.
            if current.box_id and current.box_released_at is None:
                self.store.add_audit(
                    "player", "prebind_join_unconfirmed", comp.id, player_id,
                    details_json=json.dumps(
                        {"ok": False, "detail": detail, "bound": True,
                         "box_id": current.box_id}),
                    remote_addr=(self.client_address[0]
                                 if self.client_address else None))
                self._redirect(url)
                return
            self.store.add_audit(
                "player", "prebind_join_failed", comp.id, player_id,
                details_json=json.dumps({"ok": False, "detail": detail}),
                remote_addr=self.client_address[0] if self.client_address else None)
            self._send_html(502, web.error_page(
                502, "VM opened but join failed",
                "The VM is ready, but the automatic join did not complete: "
                f"{detail}. Reopen your VM link to retry the join.",
                back))
            return
        self._redirect(url)

    def _handle_public_reclaim(self, player_id: str) -> None:
        if self._verified_player_id() != player_id and not self._admin_actor()[0]:
            self._send_json(403, {"error": "player session required"})
            return
        player = self.store.get_player(player_id)
        if player is None or player.status == "removed":
            self._send_json(404, {"error": "unknown player"})
            return
        try:
            form = self._read_form()
        except Exception:
            self._send_json(400, {"error": "malformed form"})
            return
        if not _check_claims_csrf(self.server_secret, player_id, form.get("csrf")):
            self._send_json(403, {"error": "invalid csrf token"})
            return
        comp = self.store.get_competition(player.competition_id)
        back = pools._back_url(comp, self._public_base()) if comp else ""
        slot = None
        wanted = _form_text(form, "scenario")
        if wanted and comp is not None:
            slot = self.store.get_run_slot(player_id, wanted)
            if slot is None:
                self._send_json(400, {"error": "unknown lineup entry"})
                return
        result = claims.reclaim(self.store, comp, player, back_url=back,
                                slot=slot, expected_url=form.get("expected_url"))
        if result.get("url"):
            # ``reclaim`` may return a portal URL while another request has
            # already replaced the reservation.  Re-read the mirror/slot and
            # only publish a revision link for the row that was actually
            # stored; an expired portal URL must not be offered again here.
            fresh = self.store.get_player(player_id)
            target = (claims._claim_slot(self.store, comp, fresh, slot)
                      if fresh is not None and comp is not None else None)
            if target is None or target.claim_url != result["url"]:
                result["url"] = None
            else:
                result["url"] = _public_console_link(
                    target, player_id, wanted or None)
        self.store.add_audit(
            "player", "claim_reclaim", comp.id if comp else None, player_id,
            details_json=json.dumps({"ok": bool(result.get("ok")),
                                     "error": result.get("error"),
                                     **({"scenario": wanted} if wanted else {})}),
            remote_addr=self.client_address[0] if self.client_address else None)
        if "application/json" in (self.headers.get("Accept") or ""):
            self._send_json(200 if result.get("ok") else 502, result)
            return
        if comp is None:
            self._redirect("/")
            return
        run_url = f"/c/{comp.slug}/me#player-boxes"
        if not result.get("ok"):
            self._send_html(502, web.error_page(
                502, "Could not prepare a VM",
                "Return to your run to check the VM status or try again.", run_url))
            return
        self._redirect(run_url)

    def _handle_public_join(self, slug: str) -> None:
        if self._rate_limited("public-join"):
            return
        if not self._same_origin_post():
            self._send_html(403, web.error_page(
                403, "Forbidden", "Cross-site join refused.", "/"))
            return
        comp = self.store.get_competition_by_slug(slug)
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "No competition lives at this address.", "/"))
            return
        try:
            form = self._read_form()
        except Exception:
            self._send_html(400, web.join_form_page(comp, "Malformed form."))
            return
        player, current = self._current_player()
        if competition.is_active_player(player, current):
            if current.id == comp.id:
                self._redirect(f"/c/{comp.slug}/me")
                return
            self._send_html(409, web.join_form_page(comp, blocked_comp=current))
            return
        name = _form_text(form, "name")
        # The cookie is the primary identity, but a cleared cookie must not
        # turn one person into two competitors: while a name is live in an
        # active run it cannot be reused elsewhere.
        name_error = competition.validate_display_name(name)
        if not name_error:
            other = self.store.find_active_player_by_name(
                competition.normalize_name(name))
            if other is not None and other.competition_id == comp.id:
                recoverable = os.environ.get("HUITZILOPOCHTLI_DISABLE_NAME_RECOVERY") != "1"
                self._send_html(409, web.join_form_page(
                    comp,
                    error=(f"'{other.display_name}' is already reserved in "
                           f"{comp.name}. One seat per name. If that is you, "
                           "use your recovery code below. An admin can also "
                           "free the seat, or just pick a different name."),
                    recoverable_name=name if recoverable else None,
                    submitted_name=name))
                return
            if other is not None and other.competition_id != comp.id:
                other_comp = self.store.get_competition(other.competition_id)
                if competition.is_active_player(other, other_comp):
                    self._send_html(409, web.join_form_page(
                        comp,
                        error=(f"'{other.display_name}' is already competing "
                               f"in {other_comp.name}. A player can be in only "
                               "one competition at a time. Choose a different "
                               "name or wait for that run to end."),
                        submitted_name=name))
                    return
        player, _code, error = competition.create_player_with_code(
            self.store, comp, name, self.server_secret)
        if error:
            status = (409 if error ==
                      "That name is already in use in another live competition."
                      else 400)
            self._send_html(status, web.join_form_page(
                comp, error, submitted_name=name))
            return
        self.store.add_audit("player", "join_reserved", comp.id, player.player_id,
                             details_json=json.dumps({"name": player.display_name}),
                             remote_addr=self.client_address[0] if self.client_address else None)
        # The claim runs OUTSIDE the request: a cold portal's first claim takes
        # minutes. The sweeper resumes a claim if the process dies first.
        threading.Thread(
            target=claims.start_seat,
            args=(self.store, comp, player),
            kwargs={"back_url":
                    pools._back_url(comp, self._public_base())},
            name=f"claim-{player.player_id[:8]}", daemon=True).start()
        self._redirect(f"/c/{comp.slug}/me", extra_headers={
            "Set-Cookie": self._player_cookie_header(player.player_id),
        })

    def _handle_public_recover(self, slug: str) -> None:
        if self._rate_limited("public-recover"):
            return
        if not self._same_origin_post():
            self._send_html(403, web.error_page(
                403, "Forbidden", "Cross-site recovery refused.", "/"))
            return
        comp = self.store.get_competition_by_slug(slug)
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "No competition lives at this address.", "/"))
            return
        if os.environ.get("HUITZILOPOCHTLI_DISABLE_NAME_RECOVERY") == "1":
            self._send_html(403, web.error_page(
                403, "Seat recovery disabled",
                "Ask the organizer to reissue your join code or share your team link.",
                f"/c/{comp.slug}/join"))
            return
        try:
            form = self._read_form()
        except Exception:
            form = {}
        name = _form_text(form, "name")
        credential = _form_text(form, "recovery_code").strip().lower().encode("utf-8")
        cookie = None
        with self.store.atomic():
            seated, current = self._current_player()
            if (not competition.is_active_player(seated, current)
                    and competition.validate_display_name(name) is None):
                other = self.store.find_active_player_by_name(competition.normalize_name(name))
                if other is not None and other.competition_id == comp.id:
                    if _verify_seat_recovery_code(
                            self.server_secret, other.player_id, credential,
                            time.time()):
                        self.store.revoke_captain_sessions(other.player_id)
                        cookie = self._player_cookie_header(other.player_id)
                        self.store.add_audit(
                            "player", "seat_recover", comp.id, other.player_id,
                            remote_addr=self.client_address[0] if self.client_address else None)
        if cookie is None:
            self._send_html(403, web.error_page(
                403, "Seat cannot be recovered",
                "Enter the seat name and recovery code, or ask the organizer.",
                f"/c/{comp.slug}/join"))
            return
        self._redirect(f"/c/{comp.slug}/me", extra_headers={"Set-Cookie": cookie})

    def _session_member_handle(self, player_id: str, session) -> str:
        """Display handle for a teammate session ('' for captain sessions).

        Sessions store the normalized handle; map it back to the roster's
        display form so teammates can tell which handle they hold.
        """
        if not session or not session[1]:
            return ""
        for handle, _added in self.store.list_team_members(player_id):
            if normalize_name(handle) == session[1]:
                return handle
        return session[1]

    def _team_context(self, comp, player) -> dict:
        if not player.team_token_plain and competition.is_active_player(player, comp):
            with self.store.atomic():
                player = self.store.get_player(player.player_id) or player
                if not player.team_token_plain and player.status != "removed":
                    competition.rotate_team_token(self.store, player, self.server_secret)
                    player = self.store.get_player(player.player_id)
        url = (f"{self._public_base()}/c/{comp.slug}/team/"
               f"{player.team_token_plain}") if player.team_token_plain else ""
        session = self._player_session()
        is_captain = bool(session) and session[0] == player.player_id and session[1] is None
        recovery_code = ""
        if (session == (player.player_id, None)
                and os.environ.get("HUITZILOPOCHTLI_DISABLE_NAME_RECOVERY") != "1"):
            recovery_code = claims.seat_recovery_code(
                self.server_secret, player.player_id, now=time.time())
        return {"team_members": self.store.list_team_members(player.player_id),
                "team_url": url, "recovery_code": recovery_code,
                "is_captain": is_captain,
                "member_handle": self._session_member_handle(player.player_id, session)}

    def _resolve_team_token(self, slug: str, token: str):
        comp = self.store.get_competition_by_slug(slug)
        if comp is None:
            return None, None
        if not token:
            return comp, None
        player = self.store.get_player_by_team_token(
            competition.hash_team_token(self.server_secret, token))
        if player is None or player.competition_id != comp.id:
            return comp, None
        return comp, player

    def _handle_public_team(self, slug: str, token: Optional[str]) -> None:
        comp, player = self._resolve_team_token(slug, token or "")
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "No competition lives at this address.", "/"))
            return
        if player is None:
            self._send_html(403, web.error_page(
                403, "Team link not valid",
                "That team link was rotated or belongs to another "
                "competition. Ask a teammate for the current link.",
                f"/c/{comp.slug}"))
            return
        if not competition.is_active_player(player, comp):
            self._send_html(409, web.team_join_page(
                comp, player, "",
                blocked_msg="This team's run is no longer active."))
            return
        self.store.add_audit(
            "player", "team_link_open", comp.id, player.player_id,
            remote_addr=self.client_address[0] if self.client_address else None)
        seated, seated_comp = self._current_player()
        if competition.is_active_player(seated, seated_comp):
            if seated_comp.id == comp.id:
                if seated.player_id == player.player_id:
                    self._redirect(f"/c/{comp.slug}/me")
                    return
                self._send_html(409, web.team_join_page(
                    comp, player, "",
                    blocked_msg=(f"You're already seated on another team in "
                                 f"{comp.name}. Finish (or leave) that run "
                                 "before joining this one.")))
            else:
                self._send_html(409, web.team_join_page(
                    comp, player, "",
                    blocked_msg=(f"You're already in {seated_comp.name}. A "
                                 "player can compete in only one competition "
                                 "at a time.")))
            return
        self._send_html(200, web.team_join_page(
            comp, player,
            claims.player_csrf(self.server_secret, player.player_id)))

    def _handle_team_join(self, slug: str, token: Optional[str]) -> None:
        """POST /c/<slug>/team/<token>: the landing page's name form. The link is
        the credential (128-bit, HMAC-hashed server-side); the CSRF token is derived
        from the seat it resolves to."""
        if self._rate_limited("team-join"):
            return
        if not self._same_origin_post():
            self._send_html(403, web.error_page(
                403, "Forbidden", "Cross-site team join refused.", "/"))
            return
        comp, player = self._resolve_team_token(slug, token or "")
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "No competition lives at this address.", "/"))
            return
        if player is None:
            self._send_html(403, web.error_page(
                403, "Team link not valid",
                "That team link was rotated or belongs to another "
                "competition. Ask a teammate for the current link.",
                f"/c/{comp.slug}"))
            return
        if not competition.is_active_player(player, comp):
            self._send_html(409, web.team_join_page(
                comp, player, "",
                blocked_msg="This team's run is no longer active."))
            return
        seated, seated_comp = self._current_player()
        if competition.is_active_player(seated, seated_comp):
            if seated_comp.id == comp.id:
                if seated.player_id == player.player_id:
                    self._redirect(f"/c/{comp.slug}/me")
                    return
                self._send_html(409, web.team_join_page(
                    comp, player, "",
                    blocked_msg=(f"You're already seated on another team in "
                                 f"{comp.name}. Finish (or leave) that run "
                                 "before joining this one.")))
            else:
                self._send_html(409, web.team_join_page(
                    comp, player, "",
                    blocked_msg=(f"You're already in {seated_comp.name}. A "
                                 "player can compete in only one competition "
                                 "at a time.")))
            return
        try:
            form = self._read_form()
        except Exception:
            form = {}
        csrf = claims.player_csrf(self.server_secret, player.player_id)
        if not _check_claims_csrf(self.server_secret, player.player_id,
                                  form.get("csrf")):
            self._send_html(403, web.error_page(
                403, "Invalid CSRF token",
                "Go back, reload the page, and try again.", "/"))
            return
        raw_name = _form_text(form, "name")
        handle = competition.validate_member_handle(raw_name)
        if handle is None:
            self._send_html(400, web.team_join_page(
                comp, player, csrf,
                error="Enter the name you compete under (up to 60 "
                      "characters; spaces are fine).",
                submitted_name=raw_name))
            return
        if competition.normalize_name(handle) == player.display_name_norm:
            self._send_html(409, web.team_join_page(
                comp, player, csrf, error="Use your recovery code to recover the captain's seat."))
            return

        cookie = None
        with self.store.atomic():
            fresh_comp, fresh = self._resolve_team_token(slug, token or "")
            if (fresh is not None and fresh.player_id == player.player_id
                    and competition.is_active_player(fresh, fresh_comp)):
                listed = self.store.has_team_member(player.player_id, handle)
                added = not listed and self.store.add_team_member(
                    player.player_id, handle,
                    max_members=competition.named_member_slots(fresh_comp))
                if added:
                    self.store.add_audit(
                        "player", "team_member_join", comp.id, player.player_id,
                        details_json=json.dumps({"handle": handle}),
                        remote_addr=self.client_address[0] if self.client_address else None)
                if listed or added:
                    cookie = self._player_cookie_header(player.player_id, handle)
        if fresh is None or not competition.is_active_player(fresh, fresh_comp):
            self._send_html(403, web.error_page(
                403, "Team link expired", "Ask a teammate for the current link.", "/"))
        elif cookie is None:
            self._send_html(409, web.team_join_page(
                comp, player, csrf,
                error=f"This team's roster is full ({comp.max_team_members} members, the captain counted).",
                submitted_name=raw_name))
        else:
            self._redirect(f"/c/{comp.slug}/me", extra_headers={"Set-Cookie": cookie})

    def _handle_team_manage(self, slug: str) -> None:
        comp = self.store.get_competition_by_slug(slug)
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "No competition lives at this address.", "/"))
            return
        player, current = self._current_player()
        if (player is None or current is None or current.id != comp.id
                or not competition.is_active_player(player, current)):
            self._redirect("/")
            return
        session = self._player_session()
        if session != (player.player_id, None):
            # Member sessions have handle_norm populated. Only a captain
            # session may rotate the shared link or change team membership.
            self._send_html(403, web.error_page(
                403, "Captain access required",
                "Only the team captain can manage the team link and members.",
                f"/c/{comp.slug}/me"))
            return
        try:
            form = self._read_form()
        except Exception:
            form = {}
        if not _check_claims_csrf(self.server_secret, player.player_id,
                                  form.get("csrf")):
            self._send_html(403, web.error_page(
                403, "Invalid CSRF token",
                "Go back, reload the page, and try again.",
                f"/c/{comp.slug}/me"))
            return
        action = form.get("action")
        handle = competition.validate_member_handle(_form_text(form, "handle"))
        with self.store.atomic():
            fresh, current = self._current_player()
            session = self._player_session()
            if (fresh is None or fresh.player_id != player.player_id
                    or not competition.is_active_player(fresh, current)
                    or session != (fresh.player_id, None)):
                changed = False
            elif action == "rotate":
                changed = competition.rotate_team_token(self.store, fresh, self.server_secret)
                if changed:
                    self.store.revoke_teammate_sessions(fresh.player_id)
            elif action == "add" and handle and competition.normalize_name(handle) != fresh.display_name_norm:
                changed = self.store.add_team_member(
                    fresh.player_id, handle, max_members=competition.named_member_slots(current))
            elif action == "remove" and handle and self.store.has_team_member(fresh.player_id, handle):
                # Replace the shared invite before invalidating this member's sessions.
                changed = competition.rotate_team_token(self.store, fresh, self.server_secret)
                if changed:
                    self.store.remove_team_member(fresh.player_id, handle)
            else:
                changed = False
            if changed:
                audit_action = "team_link_rotate" if action == "rotate" else f"team_member_{action}"
                self.store.add_audit(
                    "player", audit_action, comp.id, player.player_id,
                    details_json=json.dumps({"handle": handle}) if handle else None,
                    remote_addr=self.client_address[0] if self.client_address else None)
        self._redirect(f"/c/{comp.slug}/me")

    def _handle_public_leave(self, slug: str) -> None:
        comp = self.store.get_competition_by_slug(slug)
        if comp is None:
            self._send_html(404, web.error_page(
                404, "Competition not found",
                "No competition lives at this address.", "/"))
            return
        player, current = self._current_player()
        if player is None or current is None or current.id != comp.id:
            self._redirect("/")
            return
        try:
            form = self._read_form()
        except Exception:
            form = {}
        if not _check_claims_csrf(self.server_secret, player.player_id,
                                  form.get("csrf")):
            self._send_html(403, web.error_page(
                403, "Invalid CSRF token",
                "Go back, reload the page, and try again.", "/"))
            return
        with pools.portal_operation(comp.id) as allowed:
            with pools._player_lock(player.player_id), self.store.atomic():
                player, current = self._current_player()
                if (not competition.is_active_player(player, current)
                        or current.id != comp.id):
                    self._redirect("/", extra_headers={"Set-Cookie": self._clear_player_cookie()})
                    return
                had_box = player.started_at is not None or bool(player.box_id)
                self.store.remove_player(player.player_id)
            released = 0
            if allowed:
                released, _pending = claims.drain_workshop_releases(self.store, comp.id)
            self.store.add_audit(
                "player", "player_leave", comp.id, player.player_id,
                details_json=json.dumps({"released_vm": bool(released), "had_box": had_box}),
                remote_addr=self.client_address[0] if self.client_address else None)
        self._redirect("/", extra_headers={
            "Set-Cookie": self._clear_player_cookie()})

