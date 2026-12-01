"""Public competition, player, and team HTTP route handlers."""
import json
import os
import threading
import time
from typing import Optional
from urllib.parse import quote, urlencode

from engine import claims, competition, leaderboard, scenario as scenario_mod, web, workshop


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
        if rest[1] == "join" and len(rest) >= 3 and rest[2] == "success":
            pid = self._verified_player_id()
            player = self.store.get_player(pid) if pid else None
            if player is None or player.competition_id != comp.id:
                self._send_html(404, web.error_page(
                    404, "No player session",
                    "Join again to get a new slot.", f"/c/{comp.slug}/join"))
                return
            if player.box_id:
                self._redirect("/")
                return
            self._send_html(200, web.join_success_page(
                comp, player, join_code=player.join_code_plain or "",
                csrf=claims.player_csrf(self.server_secret, player.player_id),
                admin=is_admin,
                boxes=competition.seat_boxes_view(self.store, comp, player),
                **self._team_context(comp, player)))
            return
        if rest[1] == "join":
            player, current = self._current_player()
            if competition.is_active_player(player, current):
                if current.id == comp.id:
                    self._redirect("/")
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
        if rest[1] == "me":
            pid = self._verified_player_id()
            player = self.store.get_player(pid) if pid else None
            if player is None or player.competition_id != comp.id:
                self._send_html(404, web.error_page(
                    404, "No player session",
                    "Open the join page to enter this competition.",
                    f"/c/{comp.slug}/join"))
                return
            if claims.rotate_code_if_needed(
                    self.store, player, self.server_secret,
                    back_url=f"{self._public_base()}/c/{comp.slug}/join/success"):
                player = self.store.get_player(player.player_id)
            data = competition.leaderboard_payload(self.store, comp)
            if comp.leaderboard_hidden:
                row = competition.player_board_row(self.store, comp, player)
            else:
                row = next((r for r in data["leaderboard"]
                            if r["player_id"] == player.player_id), None)
            self._send_html(200, web.player_page(
                comp, player, row, player.claim_url,
                csrf=claims.player_csrf(self.server_secret, player.player_id),
                admin=is_admin, join_code=player.join_code_plain or "",
                boxes=competition.seat_boxes_view(self.store, comp, player),
                **self._team_context(comp, player)))
            return
        if rest[1] == "team" and len(rest) >= 3:
            self._handle_public_team(rest[0], rest[2])
            return
        self._send_html(404, web.error_page(404, "Not found",
                                            "The page you requested does not exist.",
                                            f"/c/{comp.slug}"))

    def _handle_public_me(self) -> None:
        pid = self._verified_player_id()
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
                "claim_url": player.claim_url,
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
        back = (f"{self._public_base()}/c/{comp.slug}/join/success" if comp else "")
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
        if comp is not None:
            boxes = competition.seat_boxes_view(self.store, comp, player)
            if boxes:
                payload["boxes"] = boxes
        self._send_json(200, payload)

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
        if not claims.check_csrf(self.server_secret, player_id, form.get("csrf")):
            self._send_json(403, {"error": "invalid csrf token"})
            return
        comp = self.store.get_competition(player.competition_id)
        back = f"{self._public_base()}/c/{comp.slug}/join/success" if comp else ""
        slot = None
        wanted = str(form.get("scenario", "") or "")
        if wanted and comp is not None:
            slot = self.store.get_run_slot(player_id, wanted)
            if slot is None:
                self._send_json(400, {"error": "unknown lineup entry"})
                return
        result = claims.reclaim(self.store, comp, player, back_url=back,
                                slot=slot)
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
        self._redirect(back)



    def _handle_public_join(self, slug: str) -> None:
        if self._rate_limited():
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
                self._redirect("/")
                return
            self._send_html(409, web.join_form_page(comp, blocked_comp=current))
            return
        name = str(form.get("name", ""))
        # The cookie is the primary identity, but a cleared cookie must not
        # turn one person into two competitors: while a name is live in an
        # active run it cannot be reused elsewhere.
        name_error = competition.validate_display_name(name)
        if not name_error:
            other = self.store.find_active_player_by_name(
                competition.normalize_name(name))
            if other is not None and other.competition_id == comp.id:
                any_bound = bool(
                    other.box_id or any(
                        s.box_id for s in self.store.list_run_slots(other.player_id)
                    )
                )
                recovery_allowed = (
                    os.environ.get("HUITZILOPOCHTLI_DISABLE_NAME_RECOVERY") != "1"
                )
                recoverable = (
                    recovery_allowed and other.status == "invited" and not any_bound
                )
                self._send_html(409, web.join_form_page(
                    comp,
                    error=(f"'{other.display_name}' is already reserved in "
                           f"{comp.name}. One seat per name. If that is you, "
                           "recover your seat below; otherwise an admin can "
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
                               "one competition at a time — choose a different "
                               "name or wait for that run to end."),
                        submitted_name=name))
                    return
        player, code, error = competition.create_player_with_code(
            self.store, comp, name, self.server_secret)
        if error:
            self._send_html(400, web.join_form_page(comp, error, submitted_name=name))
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
                    f"{self._public_base()}/c/{comp.slug}/join/success"},
            name=f"claim-{player.player_id[:8]}", daemon=True).start()
        self._redirect("/", extra_headers={
            "Set-Cookie": self._player_cookie_header(player.player_id),
        })

    def _handle_public_recover(self, slug: str) -> None:
        if self._rate_limited():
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
        name = str(form.get("name", ""))
        name_error = competition.validate_display_name(name)
        other = None if name_error else self.store.find_active_player_by_name(
            competition.normalize_name(name))
        any_bound = bool(
            other is not None and (
                other.box_id or any(
                    s.box_id for s in self.store.list_run_slots(other.player_id)
                )
            )
        )
        if (other is None or other.competition_id != comp.id
                or other.status != "invited" or any_bound):
            self._send_html(403, web.error_page(
                403, "Seat cannot be recovered",
                "No seat in this competition is waiting for a box under "
                "that name. If you already had a VM or your run is over, "
                "ask the organizer; otherwise join with a different name.",
                f"/c/{comp.slug}/join"))
            return
        self.store.add_audit("player", "seat_recover", comp.id, other.player_id,
                             details_json=json.dumps(
                                 {"name": other.display_name}),
                             remote_addr=self.client_address[0]
                             if self.client_address else None)
        self._redirect("/", extra_headers={
            "Set-Cookie": self._player_cookie_header(other.player_id),
        })

    def _team_context(self, comp, player) -> dict:
        if not player.team_token_plain:
            competition.rotate_team_token(self.store, player,
                                          self.server_secret)
            player = self.store.get_player(player.player_id)
        url = (f"{self._public_base()}/c/{comp.slug}/team/"
               f"{player.team_token_plain}") if player.team_token_plain else ""
        return {"team_members": self.store.list_team_members(player.player_id),
                "team_url": url}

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
                    self._redirect("/")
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
                    self._redirect("/")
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
        if not claims.check_csrf(self.server_secret, player.player_id,
                                 form.get("csrf")):
            self._send_html(403, web.error_page(
                403, "Invalid CSRF token",
                "Go back, reload the page, and try again.", "/"))
            return
        raw_name = str(form.get("name", ""))
        handle = competition.validate_member_handle(raw_name)
        if handle is None:
            self._send_html(400, web.team_join_page(
                comp, player, csrf,
                error="Enter the name you compete under (up to 60 "
                      "characters; spaces are fine).",
                submitted_name=raw_name))
            return
        # The captain is the seat itself and never has a team_members row; if
        # they open their own link in another browser, seat them without
        # duplicating them or consuming an extra roster slot.
        is_captain = (competition.normalize_name(handle) == player.display_name_norm)
        if not is_captain:
            # The cap counts the captain, but an already-listed teammate claims no
            # new slot; the cap is checked atomically with the insert.
            listed = self.store.has_team_member(player.player_id, handle)
            if not listed and competition.team_roster_full(self.store, comp,
                                                           player):
                self._send_html(409, web.team_join_page(
                    comp, player, csrf,
                    error=(f"This team's roster is full ({comp.max_team_members} "
                           "members, the captain counted). Ask a teammate to "
                           "free a spot or the organizer to raise the cap."),
                    submitted_name=raw_name))
                return
            if self.store.add_team_member(player.player_id, handle,
                                          max_members=competition.named_member_slots(
                                              comp)):
                self.store.add_audit(
                    "player", "team_member_join", comp.id, player.player_id,
                    details_json=json.dumps({"handle": handle}),
                    remote_addr=self.client_address[0]
                    if self.client_address else None)
            elif not listed and competition.team_roster_full(self.store, comp,
                                                             player):
                self._send_html(409, web.team_join_page(
                    comp, player, csrf,
                    error=(f"This team's roster is full ({comp.max_team_members} "
                           "members, the captain counted). Ask a teammate to "
                           "free a spot or the organizer to raise the cap."),
                    submitted_name=raw_name))
                return
        self._redirect("/", extra_headers={
            "Set-Cookie": self._player_cookie_header(player.player_id),
        })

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
        try:
            form = self._read_form()
        except Exception:
            form = {}
        if not claims.check_csrf(self.server_secret, player.player_id,
                                 form.get("csrf")):
            self._send_html(403, web.error_page(
                403, "Invalid CSRF token",
                "Go back, reload the page, and try again.",
                f"/c/{comp.slug}/me"))
            return
        action = form.get("action")
        if action == "rotate":
            if competition.rotate_team_token(self.store, player,
                                             self.server_secret) is None:
                self._send_html(500, web.error_page(
                    500, "Could not rotate the link", "Try again.",
                    f"/c/{comp.slug}/me"))
                return
            self.store.add_audit("player", "team_link_rotate", comp.id,
                                 player.player_id,
                                 remote_addr=self.client_address[0]
                                 if self.client_address else None)
        elif action in ("add", "remove"):
            handle = competition.validate_member_handle(
                str(form.get("handle", "")))
            if handle is None:
                self._redirect(f"/c/{comp.slug}/me")
                return
            if action == "add":
                if competition.normalize_name(handle) == player.display_name_norm:
                    added = False
                else:
                    added = self.store.add_team_member(
                        player.player_id, handle,
                        max_members=competition.named_member_slots(comp))
            else:
                added = self.store.remove_team_member(player.player_id, handle)
            if added:
                self.store.add_audit(
                    "player", f"team_member_{action}", comp.id,
                    player.player_id,
                    details_json=json.dumps({"handle": handle}),
                    remote_addr=self.client_address[0]
                    if self.client_address else None)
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
        if not claims.check_csrf(self.server_secret, player.player_id,
                                 form.get("csrf")):
            self._send_html(403, web.error_page(
                403, "Invalid CSRF token",
                "Go back, reload the page, and try again.", "/"))
            return
        with claims._player_lock(player.player_id):
            player = self.store.get_player(player.player_id)
            if not competition.is_active_player(player, comp):
                self._redirect("/", extra_headers={
                    "Set-Cookie": self._clear_player_cookie()})
                return
            released = False
            base, _secret = claims.config()
            uids = {s.claim_uid for s in self.store.list_run_slots(
                player.player_id) if s.claim_uid}
            if player.claim_uid:
                uids.add(player.claim_uid)
            if base and uids:
                for uid in sorted(uids):
                    try:
                        workshop.release_vm(base, uid)
                        released = True
                    except workshop.WorkshopError:
                        pass
            had_box = bool(player.box_id)
            self.store.remove_player(player.player_id)
            self.store.update_player(
                player.player_id, claim_url=None, claim_uid=None, claim_ticket=None,
                claim_error=None)
            self.store.add_audit(
                "player", "player_leave", comp.id, player.player_id,
                details_json=json.dumps({"released_vm": released,
                                         "had_box": had_box}),
                remote_addr=self.client_address[0] if self.client_address else None)
        self._redirect("/", extra_headers={
            "Set-Cookie": self._clear_player_cookie()})

