diff --git a/engine/routes/admin.py b/engine/routes/admin.py
index 12acb2c..7f64116 100644
--- a/engine/routes/admin.py
+++ b/engine/routes/admin.py
@@ -505,7 +505,15 @@ class AdminRoutesMixin:
             raw = str(form.get("ends_at", "")).strip()
             if not raw:
                 was = comp.scheduled_end_at
-                self.store.update_competition(comp.id, scheduled_end_at=None)
+                try:
+                    competition.schedule_end(self.store, comp, None)
+                except competition.ScheduleRefused as exc:
+                    if session is None:
+                        self._send_json(409, {"error": str(exc)})
+                    else:
+                        self._render_admin_competition(session, comp.id,
+                                                       error=str(exc))
+                    return
                 self.store.add_audit(
                     actor, "competition_schedule_end_cleared", comp.id,
                     details_json=json.dumps({"scheduled_end_at": was}),
@@ -918,13 +926,22 @@ class AdminRoutesMixin:
                 self._redirect(f"/admin/competitions/{comp.id}")
             return
         if action == "end":
-            admin_operations.end_competition(self.store, comp.id, actor, remote_addr)
-            pool = claims.cleanup_pool(self.store, self.store.get_competition(comp.id))
-            if pool["destroy_pending"]:
-                self.store.add_audit("system", "competition_pool_cleanup_pending", comp.id)
+            changed = admin_operations.end_competition(
+                self.store, comp.id, actor, remote_addr)
+            if changed:
+                pool = claims.cleanup_pool(
+                    self.store, self.store.get_competition(comp.id))
+                if pool["destroy_pending"]:
+                    self.store.add_audit(
+                        "system", "competition_pool_cleanup_pending", comp.id)
+                cleanup_pending = pool["destroy_pending"]
+            else:
+                # The store transition already ended this competition.  Repeating
+                # End must not duplicate cleanup or its audit trail.
+                cleanup_pending = False
             if session is None:
                 self._send_json(200, {
-                    "ok": True, "action": action, "cleanup_pending": pool["destroy_pending"],
+                    "ok": True, "action": action, "cleanup_pending": cleanup_pending,
                     "competition": competition.public_competition_payload(
                         self.store, self.store.get_competition(comp.id)),
                 })
@@ -992,6 +1009,7 @@ class AdminRoutesMixin:
         if not ok:
             self._send_json(403, {"error": "admin authentication required"})
             return
+        remote_addr = self.client_address[0] if self.client_address else None
         try:
             form = self._read_form()
         except Exception:
@@ -1018,7 +1036,8 @@ class AdminRoutesMixin:
                 self._send_json(409, {"error": "this seat is no longer active"})
                 return
             code = claims.seat_recovery_code(self.server_secret, player_id)
-            self.store.add_audit(actor, "player_recovery_code", comp.id, player_id)
+            self.store.add_audit(actor, "player_recovery_code", comp.id, player_id,
+                                 remote_addr=remote_addr)
             if session is None:
                 self._send_json(200, {"recovery_code": code})
             else:
@@ -1028,48 +1047,74 @@ class AdminRoutesMixin:
                 self._redirect(f"/admin/competitions/{comp.id}/teams")
             return
         if action == "reissue":
-            if player.status not in ("invited", "running") or not has_unbound_slot:
-                self._send_json(409, {"error": "reissue is only for players without a bound box"})
-                return
-            if not has_any_bound:
-                self.store.update_player(
-                    player.player_id, status="invited", box_id=None)
-            try:
-                code = claims.mint_join_code(self.store, player,
-                                             self.server_secret,
-                                             time.time() + 1800)
-            except RuntimeError as exc:
-                self._send_html(500, web.error_page(
-                    500, "Could not reissue a code", str(exc),
-                    f"/admin/competitions/{comp.id}" if comp else "/admin",
-                    admin=True))
-                return
-            base, secret = claims.config()
-            if comp and base and secret:
-                uids = []
-                if slots:
-                    uids = [s.claim_uid for s in slots if s.claim_uid and not s.box_id]
-                elif player.claim_uid:
-                    uids = [player.claim_uid]
-                for uid in uids:
+            # Serialize mint + prebind for a seat and revalidate its state in the
+            # same transaction.  Two stale Reissue requests must not leave the
+            # database with one code while the portal has another.
+            with claims._player_lock(player.player_id):
+                with self.store.atomic():
+                    player = self.store.get_player(player_id)
+                    if player is None:
+                        self._send_html(404, web.error_page(
+                            404, "Player not found",
+                            "They may have been removed from the competition.",
+                            "/admin", admin=True))
+                        return
+                    comp = self.store.get_competition(player.competition_id)
+                    slots = self.store.list_run_slots(player.player_id)
+                    has_any_bound = bool(
+                        player.box_id or any(s.box_id for s in slots))
+                    has_unbound_slot = (
+                        any(not s.box_id and not s.box_released_at
+                            for s in slots)
+                        if slots else
+                        (player.status == "invited" and not player.box_id))
+                    if (player.status not in ("invited", "running")
+                            or not has_unbound_slot):
+                        self._send_json(
+                            409, {"error": "reissue is only for players without a bound box"})
+                        return
+                    if not has_any_bound:
+                        self.store.update_player(
+                            player.player_id, status="invited", box_id=None)
                     try:
-                        workshop.push_prebind(
-                            base, uid, code, secret=secret,
-                            back_url=claims._back_url(comp, self._public_base()))
-                    except workshop.WorkshopError:
-                        pass
-            self.store.add_audit(actor, "player_reissue", comp.id if comp else None,
-                                 player.player_id, json.dumps({"code": code}))
-            if session is None:
-                self._send_json(200, {"ok": True, "player_id": player.player_id,
-                                      "join_code": code})
+                        code = claims.mint_join_code(
+                            self.store, player, self.server_secret,
+                            time.time() + 1800)
+                    except RuntimeError as exc:
+                        self._send_html(500, web.error_page(
+                            500, "Could not reissue a code", str(exc),
+                            f"/admin/competitions/{comp.id}" if comp else "/admin",
+                            admin=True))
+                        return
+                    self.store.add_audit(
+                        actor, "player_reissue", comp.id if comp else None,
+                        player.player_id, json.dumps({"code": code}),
+                        remote_addr=remote_addr)
+                base, secret = claims.config()
+                if comp and base and secret:
+                    uids = []
+                    if slots:
+                        uids = [s.claim_uid for s in slots
+                                if s.claim_uid and not s.box_id]
+                    elif player.claim_uid:
+                        uids = [player.claim_uid]
+                    for uid in uids:
+                        try:
+                            workshop.push_prebind(
+                                base, uid, code, secret=secret,
+                                back_url=claims._back_url(comp, self._public_base()))
+                        except workshop.WorkshopError:
+                            pass
+                if session is None:
+                    self._send_json(200, {"ok": True, "player_id": player.player_id,
+                                          "join_code": code})
+                    return
+                if self.flash_store is not None and comp:
+                    self.flash_store.put(
+                        session.session_hash, comp.id,
+                        f"Reissued code for {player.display_name}: {code}")
+                self._redirect(f"/admin/competitions/{comp.id}" if comp else "/admin")
                 return
-            if self.flash_store is not None and comp:
-                self.flash_store.put(session.session_hash, comp.id,
-                                     f"Reissued code for "
-                                     f"{player.display_name}: {code}")
-            self._redirect(f"/admin/competitions/{comp.id}" if comp else "/admin")
-            return
         if action == "retry-claim":
             if player.status not in ("invited", "running") or not has_unbound_slot:
                 self._send_json(409, {"error": "only an unbound slot can claim a VM"})
@@ -1078,7 +1123,8 @@ class AdminRoutesMixin:
                     if comp else "")
             if slots and len(slots) > 1:
                 results = [
-                    claims.reclaim(self.store, comp, player, back_url=back, slot=s)
+                    claims.reclaim(self.store, comp, player, back_url=back, slot=s,
+                                   expected_url=s.claim_url)
                     for s in slots if not s.box_id and not s.box_released_at
                 ]
                 result = results[0] if len(results) == 1 else {
@@ -1086,12 +1132,14 @@ class AdminRoutesMixin:
                     "slots": results,
                 }
             else:
-                result = claims.reclaim(self.store, comp, player, back_url=back)
+                result = claims.reclaim(self.store, comp, player, back_url=back,
+                                        expected_url=player.claim_url)
             self.store.add_audit(actor, "player_retry_claim",
                                  comp.id if comp else None, player.player_id,
                                  details_json=json.dumps(
                                      {"ok": bool(result.get("ok")),
-                                      "error": result.get("error")}))
+                                      "error": result.get("error")}),
+                                 remote_addr=remote_addr)
             if session is None:
                 self._send_json(200 if result.get("ok") else 502, result)
                 return
@@ -1104,7 +1152,11 @@ class AdminRoutesMixin:
                                                "keep -- this seat has no box "
                                                "yet; remove it instead"})
                 return
-            self.store.set_player_status(player.player_id, "disqualified")
+            if not self.store.set_player_status(
+                    player.player_id, "disqualified", expected=player.status):
+                self._send_json(409, {"error": "player status changed; reload and try again"})
+                return
+
         elif action == "reinstate":
             if player.status != "disqualified":
                 self._send_json(409, {"error": "only a disqualified player "
@@ -1118,7 +1170,11 @@ class AdminRoutesMixin:
                 prior = "running"
             else:
                 prior = "invited"
-            self.store.set_player_status(player.player_id, prior)
+            if not self.store.set_player_status(
+                    player.player_id, prior, expected="disqualified"):
+                self._send_json(409, {"error": "player status changed; reload and try again"})
+                return
+
         elif action == "remove":
             with claims.portal_operation(player.competition_id) as allowed:
                 with claims._player_lock(player.player_id):
@@ -1146,7 +1202,8 @@ class AdminRoutesMixin:
                              comp.id if comp else None, player.player_id,
                              details_json=json.dumps({
                                  "released_vm": released,
-                                 "keeps_playing": action == "disqualify"}))
+                                 "keeps_playing": action == "disqualify"}),
+                             remote_addr=remote_addr)
         if session is None:
             self._send_json(200, {"ok": True, "action": action})
             return
