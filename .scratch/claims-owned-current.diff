diff --git a/engine/admin_operations.py b/engine/admin_operations.py
index cbe4c19..9650ec3 100644
--- a/engine/admin_operations.py
+++ b/engine/admin_operations.py
@@ -158,8 +158,13 @@ def start_competition(store, comp, actor, remote_addr, *, operation_id=None, war
 
 
 def end_competition(store, competition_id, actor, remote_addr):
-    store.end_competition(competition_id)
-    store.add_audit(actor, "competition_end", competition_id, remote_addr=remote_addr)
+    """End once; duplicate End requests neither audit nor redo player updates."""
+    with store.atomic():
+        changed = store.end_competition(competition_id)
+        if changed:
+            store.add_audit(actor, "competition_end", competition_id,
+                            remote_addr=remote_addr)
+        return changed
 
 
 def operation_status(store, operation_id):
diff --git a/engine/claims.py b/engine/claims.py
index a2bbcaf..7668f5e 100644
--- a/engine/claims.py
+++ b/engine/claims.py
@@ -15,7 +15,7 @@ import re
 import threading
 import time
 from typing import Optional
-from urllib.parse import urlencode
+from urllib.parse import quote, urlencode
 
 from engine import competition, scenario as scenario_mod, workshop
 from engine.pools import (  # noqa: F401
@@ -107,6 +107,11 @@ RETRY_MIN_INTERVAL = 15.0
 MAX_RETRY_BACKOFF = 300.0
 CODE_TTL_S = 1800
 CODE_REFRESH_MARGIN = 600.0
+# Recovery credentials are deliberately shorter-lived than the browser session.
+# The window keeps the existing 40-hex-character, stateless credential format:
+# both the dashboard and the recovery form derive the same code until the next
+# window, then the old code stops verifying.
+SEAT_RECOVERY_WINDOW_S = 24 * 60 * 60
 
 
 def player_csrf(server_secret: bytes, player_id: str) -> str:
@@ -115,12 +120,39 @@ def player_csrf(server_secret: bytes, player_id: str) -> str:
 
 
 def check_csrf(server_secret: bytes, player_id: str, token) -> bool:
-    return bool(token) and hmac.compare_digest(
-        player_csrf(server_secret, player_id), str(token))
+    """Compare a submitted CSRF token without leaking form-decoding errors.
+
+    ``str`` is used deliberately: JSON form values can be arrays or numbers,
+    while Unicode strings may contain a lone surrogate.  Both are converted to
+    bytes with ``surrogatepass`` so ``hmac.compare_digest`` never receives an
+    unsupported string pair or raises a UTF-8 ``UnicodeEncodeError``.  Malformed
+    values simply fail verification, just as an ordinary wrong token does.
+    """
+    try:
+        if not token:
+            return False
+        supplied = str(token).encode("utf-8", "surrogatepass")
+        expected = player_csrf(server_secret, player_id).encode(
+            "utf-8", "surrogatepass")
+        return hmac.compare_digest(expected, supplied)
+    except Exception:
+        return False
 
 
-def seat_recovery_code(server_secret: bytes, player_id: str) -> str:
-    return hmac.new(server_secret, b"huitz-recover:" + player_id.encode(),
+def seat_recovery_code(server_secret: bytes, player_id: str,
+                       now: Optional[float] = None) -> str:
+    """Return the current time-windowed seat recovery credential.
+
+    A recovery code must not be a permanent bearer credential for the seat.
+    Including the UTC-day window in the HMAC makes the code expire at the next
+    window boundary without requiring a schema change or a second verification
+    call site.  ``now`` is injectable for deterministic lifecycle tests.
+    """
+    now = time.time() if now is None else now
+    window = int(now // SEAT_RECOVERY_WINDOW_S)
+    message = (b"huitz-recover:" + player_id.encode("utf-8") + b":" +
+               str(window).encode("ascii"))
+    return hmac.new(server_secret, message,
                     hashlib.sha256).hexdigest()[:40]
 
 
@@ -174,6 +206,18 @@ def _claim_slot(store: Store, comp: CompetitionRecord, player: PlayerRecord, slo
     return _mirror_slot(store, comp, player) if comp is not None else None
 
 
+def _expected_url_mismatch(player: PlayerRecord, slot, expected_url) -> bool:
+    """Whether a stale reclaim caller must leave the current claim untouched."""
+    if expected_url is None:
+        return False
+    target = slot if slot is not None else player
+    return bool(target.claim_ticket or expected_url not in (
+        target.claim_url or "",
+        console_link(player.player_id, target.claim_url),
+        console_link(player.player_id, target.claim_url,
+                     slot.scenario_name if slot is not None else None)))
+
+
 def _claim_open(comp, player, now=None) -> bool:
     # A paused competition accepts no new claims or re-claims: the seat is
     # frozen with the rest of the competition.
@@ -269,6 +313,10 @@ def release_seat_claims(store: Store, player: PlayerRecord, *,
 def _record_error(store: Store, player: PlayerRecord, message,
                   slot=None) -> None:
     text = (str(message) or "claim failed").strip()[:500]
+    # Workshop errors can originate in decoded portal JSON.  SQLite and the
+    # HTML/JSON response encoders use strict UTF-8, so turn lone surrogates
+    # into replacement characters rather than dropping the response thread.
+    text = text.encode("utf-8", "replace").decode("utf-8")
     attempts = ((slot.claim_attempts if slot is not None
                  else player.claim_attempts) or 0) + 1
     comp = store.get_competition(player.competition_id)
@@ -343,6 +391,13 @@ def _start_locked(store: Store, comp: CompetitionRecord, player: PlayerRecord,
     if box_id:
         return {"ok": True, "bound": True}
     if claim_url:
+        if claim_url_expired(target):
+            # The portal's reservation clock can expire while the engine is
+            # still looking at a stale row.  Reclaim through the same path as
+            # an administrator retry so the old uid is released before a new
+            # claim is made.
+            return _reclaim_locked(store, comp, player, back_url=back_url,
+                                   slot=slot, expected_url=claim_url)
         return {"ok": True, "url": claim_url}
     if claim_ticket:
         return {"ok": True, "pending": True}
@@ -468,9 +523,22 @@ def _poll_locked(store: Store, player: PlayerRecord, *, now: Optional[float] = N
                                       secret=secret or None)
     except workshop.WorkshopError as exc:
         _record_error(store, player, exc, slot=slot)
+        if getattr(exc, "status", None) in (404, 410):
+            # The portal no longer knows this ticket (for example after a
+            # portal restart or VM retirement).  Leave the seat claimable so
+            # the sweeper can mint a replacement instead of polling forever.
+            _set_claim_state(store, comp, player, slot, claim_ticket=None)
         return store.get_player(player.player_id)
     status = result.get("status")
-    if status == "ready" and (result.get("open_url") or result.get("url")):
+    if status == "ready" and (result.get("uid")
+                              or result.get("open_url") or result.get("url")):
+        if result.get("uid") and not (result.get("open_url") or result.get("url")):
+            # Redeem responses may contain only the stable VM uid.  The portal
+            # exposes that same uid at /r/<uid>; deriving it here avoids
+            # stranding an otherwise ready ticket forever.
+            result = dict(result)
+            result["open_url"] = (f"{base.rstrip('/')}/r/"
+                                  f"{quote(str(result['uid']), safe='')}")
         _apply_ready(store, player, result, comp=comp, slot=slot)
     elif status in ("error", "expired"):
         _record_error(store, player, result.get("detail")
@@ -600,17 +668,16 @@ def _reclaim_locked(store: Store, comp: CompetitionRecord, player: PlayerRecord,
     if target.box_id or target.box_released_at is not None:
         return {"ok": False, "error": "this slot already has a bound or released box"}
     # An automatic retry or another teammate may already have acted.
-    if expected_url is not None and (
-            target.claim_ticket or expected_url not in (
-                target.claim_url or "",
-                console_link(player.player_id, target.claim_url),
-                console_link(player.player_id, target.claim_url,
-                             slot.scenario_name if slot is not None else None))):
+    if _expected_url_mismatch(player, slot, expected_url):
         return {"ok": True}
     base, _secret = config()
     if target.claim_uid:
         with store.atomic():
-            current = _claim_slot(store, comp, player, slot)
+            current_player = store.get_player(player.player_id) or player
+            current_slot = _claim_slot(store, comp, current_player, slot)
+            if _expected_url_mismatch(current_player, current_slot, expected_url):
+                return {"ok": True}
+            current = current_slot
             if current is not None:
                 if current.box_id or current.box_released_at is not None:
                     return {"ok": False, "error": "this slot already has a bound or released box"}
@@ -620,6 +687,14 @@ def _reclaim_locked(store: Store, comp: CompetitionRecord, player: PlayerRecord,
             _record_error(store, player, "Could not release the current VM. Try again.", slot=slot)
             return {"ok": False, "error": "Could not release the current VM. Try again."}
     with store.atomic():
+        # The caller's URL is a compare-and-swap guard, so check it again after
+        # entering the write transaction.  A replacement may have arrived
+        # between the pre-check and this clear (including when the old row had
+        # no uid and skipped the first transaction).
+        current_player = store.get_player(player.player_id) or player
+        current_slot = _claim_slot(store, comp, current_player, slot)
+        if _expected_url_mismatch(current_player, current_slot, expected_url):
+            return {"ok": True}
         if target.claim_ticket:
             store.queue_workshop_ticket(comp.id, target.claim_ticket)
         if slot is not None and target.claim_uid:
@@ -635,14 +710,38 @@ def _reclaim_locked(store: Store, comp: CompetitionRecord, player: PlayerRecord,
     return start(store, comp, fresh, back_url=back_url, slot=fresh_slot)
 
 
+def claim_url_expired(record, now: Optional[float] = None) -> bool:
+    """Whether a stored portal URL has passed its reservation deadline.
+
+    Older rows have no deadline; keeping those URLs valid is important for
+    existing competitions.  ``surrogatepass`` is deliberately not needed here:
+    this helper only reads the numeric expiry and never encodes the URL.
+    """
+    get = record.get if isinstance(record, dict) else lambda key, default=None: getattr(record, key, default)
+    if not get("claim_url"):
+        return False
+    expires_at = get("claim_expires_at")
+    if expires_at is None:
+        return False
+    try:
+        deadline = float(expires_at)
+    except (TypeError, ValueError):
+        return False
+    current = time.time() if now is None else now
+    return current >= deadline
+
+
 def console_link(player_id: str, url: Optional[str], scenario_name=None) -> Optional[str]:
     if not url:
         return None
     # This revision also lets a stale reclaim form detect a replaced VM.
-    params = {"claim": hashlib.sha256(url.encode()).hexdigest()[:24]}
+    # JSON form decoders can produce lone surrogates; hash UTF-8 bytes with
+    # surrogatepass rather than letting the response handler fail to encode.
+    params = {"claim": hashlib.sha256(
+        url.encode("utf-8", "surrogatepass")).hexdigest()[:24]}
     if scenario_name is not None:
         params["scenario"] = scenario_name
-    return f"/api/public/join/{player_id}/open?{urlencode(params)}"
+    return f"/api/public/join/{player_id}/open?{urlencode(params, encoding='utf-8', errors='surrogatepass')}"
 
 
 def describe(player: PlayerRecord) -> dict:
diff --git a/engine/competition.py b/engine/competition.py
index ff9d592..25ef7b1 100644
--- a/engine/competition.py
+++ b/engine/competition.py
@@ -23,7 +23,9 @@ from engine.store import (CompetitionRecord, JoinCodeCollision, PlayerRecord,
                           Store, normalize_name)
 
 _CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
-_CODE_LEN = 4
+# Six characters keep a full online sweep comfortably outside one 30-minute
+# code lifetime (and make the old ~19.8-bit space unnecessary).
+_CODE_LEN = 6
 _NAME_MAX = 40
 _MEMBER_MAX = 60
 _SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
@@ -55,6 +57,10 @@ def validate_display_name(name) -> Optional[str]:
         return f"Name must be at most {_NAME_MAX} characters."
     if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in cleaned):
         return "Name contains control characters."
+    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in cleaned):
+        # JSON form decoding can produce lone surrogates.  Reject them before
+        # SQLite or UTF-8 rendering ever sees the value.
+        return "Name contains lone surrogates."
     return None
 
 
@@ -80,6 +86,10 @@ def validate_member_handle(raw) -> Optional[str]:
         return None
     if any(ord(ch) < 32 and ch not in (" ", "\t") or 0x7F <= ord(ch) <= 0x9F for ch in raw):
         return None
+    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in raw):
+        # Reject lone JSON surrogates before SQLite or an HTML response tries
+        # to encode the handle as strict UTF-8.
+        return None
     cleaned = _WS_RE.sub(" ", raw.strip())
     if not cleaned or len(cleaned) > _MEMBER_MAX:
         return None
@@ -206,7 +216,8 @@ def service_rows(store: Store, comp: CompetitionRecord,
 
 def seat_boxes_view(store: Store, comp: CompetitionRecord, p) -> list:
     """Per-lineup-entry box state for the player pages:
-    {scenario_name, box_id, bound, claim_url, claim_uid, pending, error}."""
+    {scenario_name, box_id, bound, claim_url, claim_uid, claim_expires_at,
+    pending, error}."""
     lineup = store.get_competition_scenarios(comp.id)
     if len(lineup) <= 1:
         return []
@@ -220,6 +231,7 @@ def seat_boxes_view(store: Store, comp: CompetitionRecord, p) -> list:
             "bound": bool(s.box_id) if s else False,
             "claim_url": (s.claim_url if s else None),
             "claim_uid": (s.claim_uid if s else None),
+            "claim_expires_at": (s.claim_expires_at if s else None),
             "pending": bool(s.claim_ticket) if s else False,
             "error": (s.claim_error if s else None),
             "released_at": (s.box_released_at if s else None),
@@ -591,20 +603,38 @@ def schedule_end(store: Store, comp: CompetitionRecord,
                  when: Optional[float], *, now: Optional[float] = None) -> CompetitionRecord:
     """Set (``when`` as an epoch) or clear (``None``) the competition's scheduled
     end: metadata only. When the time arrives the sweeper ends the competition
-    exactly as an admin End would."""
+    exactly as an admin End would.
+
+    The expected status and previous schedule are checked in the same write as
+    the update.  A concurrent End, or a second Schedule End request, therefore
+    wins rather than leaving a stale schedule behind the competition's status.
+    """
     now = time.time() if now is None else now
-    if comp.status not in ("draft", "live"):
-        raise ScheduleRefused(
-            f"only a draft or live competition can schedule its end; "
-            f"this one is {comp.status}")
     if when is not None:
         when = float(when)
         if when <= now:
             raise ScheduleRefused("that time is in the past; pick a future moment")
         if when > now + MAX_SCHEDULE_HORIZON_S:
             raise ScheduleRefused("that time is too far out (30 days at most)")
-    store.update_competition(comp.id, scheduled_end_at=when)
-    return store.get_competition(comp.id)
+    with store.atomic():
+        fresh = store.get_competition(comp.id)
+        if fresh is None or fresh.status not in ("draft", "live"):
+            status = fresh.status if fresh is not None else "missing"
+            raise ScheduleRefused(
+                f"only a draft or live competition can schedule its end; "
+                f"this one is {status}")
+        if paused(fresh):
+            raise ScheduleRefused(
+                "This competition is paused; resume it before setting a scheduled end.")
+        changed = store.update_competition(
+            comp.id, scheduled_end_at=when,
+            expected_statuses=("draft", "live"),
+            expected_scheduled_end_at=comp.scheduled_end_at)
+        if not changed:
+            raise ScheduleRefused(
+                "The competition changed while the scheduled end was being saved; "
+                "reload and try again.")
+        return store.get_competition(comp.id)
 
 
 def sweep_scheduled_ends(store: Store, *, now: Optional[float] = None,
@@ -653,7 +683,8 @@ from engine.wire import (
 
 def handle_join(store: Store, body: dict, sig: bytes, server_secret: bytes,
                 now: Optional[float] = None,
-                next_checkin_s: int = 60) -> tuple:
+                next_checkin_s: int = 60,
+                remote_addr: Optional[str] = None) -> tuple:
     """Verify and bind a box to a player; returns (HTTP status, JSON-able
     payload)."""
     clock_override = now
@@ -733,7 +764,8 @@ def handle_join(store: Store, body: dict, sig: bytes, server_secret: bytes,
         code_, msg = messages.get(status, (409, status))
         return code_, {"error": msg}
     store.add_audit("system", "join", comp.id, player.player_id,
-                    details_json='{"box_id": %s}' % json.dumps(body["box_id"]))
+                    details_json='{"box_id": %s}' % json.dumps(body["box_id"]),
+                    remote_addr=remote_addr)
     return 200, {
         "ok": True,
         "player_id": player.player_id,
@@ -836,6 +868,14 @@ def create_player_with_code(store: Store, comp: CompetitionRecord,
         count = store.count_players(fresh_comp.id)
         if fresh_comp.max_players and count >= fresh_comp.max_players:
             return None, None, "This competition is full."
+        # The public route's occupancy check is only a precheck.  Keep the
+        # find-and-create inside this transaction so two live competitions cannot
+        # both seat the same normalized name when their requests race.
+        existing = store.find_active_player_by_name(norm)
+        if existing is not None:
+            if existing.competition_id == fresh_comp.id:
+                return None, None, "That name is already taken in this competition."
+            return None, None, "That name is already in use in another live competition."
         for _ in range(5):
             code = generate_join_code()
             try:
diff --git a/engine/leaderboard.py b/engine/leaderboard.py
index 51b257e..65f4800 100644
--- a/engine/leaderboard.py
+++ b/engine/leaderboard.py
@@ -9,16 +9,24 @@ from engine.store import Store
 
 def get_leaderboard(store: Store, scenario_name: str) -> list:
     rows = store.get_scores(scenario_name)
-    return [
-        {
-            "rank": idx + 1,
+    result = []
+    previous_total = None
+    previous_rank = 0
+    for position, row in enumerate(rows, start=1):
+        # Match the competition scoreboard: equal totals share the standard
+        # competition rank (1, 2, 2, 4), rather than exposing row order as
+        # though it were a sporting tiebreak.
+        if row.total != previous_total:
+            previous_rank = position
+            previous_total = row.total
+        result.append({
+            "rank": previous_rank,
             "box_id": row.box_id,
             "scenario_name": row.scenario_name,
             "total": row.total,
             "updated_at": row.updated_at,
-        }
-        for idx, row in enumerate(rows)
-    ]
+        })
+    return result
 
 
 def competitions_for_scenario(store: Store, scenario_name: str) -> list:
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
diff --git a/engine/store_competitions.py b/engine/store_competitions.py
index 30630f7..9669022 100644
--- a/engine/store_competitions.py
+++ b/engine/store_competitions.py
@@ -8,6 +8,9 @@ from typing import Optional
 from engine.store_records import CompetitionRecord
 
 
+_UNSET = object()
+
+
 class CompetitionsMixin:
     """Competition lifecycle, lineup, and pool pinning queries."""
 
@@ -310,7 +313,8 @@ class CompetitionsMixin:
             ).fetchall()
         return [self._competition_from_row(r) for r in rows]
 
-    def update_competition(self, comp_id: str, **fields) -> None:
+    def update_competition(self, comp_id: str, *, expected_statuses=None,
+                           expected_scheduled_end_at=_UNSET, **fields) -> bool:
         allowed = {"slug", "name", "scenario_name", "scenario_version", "status",
                    "join_open", "max_players", "max_team_members", "duration_s",
                    "workshop_pool_code", "workshop_pool_name", "auto_end",
@@ -326,13 +330,24 @@ class CompetitionsMixin:
                                         "leaderboard_hidden")
                         and isinstance(v, bool) else v)
         if not sets:
-            return
+            return False
+        where = "id = ?"
         vals.append(comp_id)
+        if expected_statuses is not None:
+            if isinstance(expected_statuses, str):
+                expected_statuses = (expected_statuses,)
+            placeholders = ",".join("?" for _ in expected_statuses)
+            where += f" AND status IN ({placeholders})"
+            vals.extend(expected_statuses)
+        if expected_scheduled_end_at is not _UNSET:
+            where += " AND scheduled_end_at IS ?"
+            vals.append(expected_scheduled_end_at)
         with self._lock:
-            self._conn.execute(
-                f"UPDATE competitions SET {', '.join(sets)} WHERE id = ?", vals
+            cur = self._conn.execute(
+                f"UPDATE competitions SET {', '.join(sets)} WHERE {where}", vals
             )
             self._commit()
+            return cur.rowcount == 1
 
     def start_competition(self, comp_id: str) -> bool:
         now = time.time()
@@ -353,20 +368,22 @@ class CompetitionsMixin:
         with self._lock:
             cur = self._conn.execute(
                 "UPDATE competitions SET status = 'ended', join_open = 0, "
-                "ended_at = ? WHERE id = ? AND status IN ('draft', 'live')",
+                "ended_at = ?, scheduled_end_at = NULL "
+                "WHERE id = ? AND status IN ('draft', 'live')",
                 (now, comp_id)
             )
-            self._conn.execute(
-                "UPDATE players SET status = 'finished', finished_at = ?, "
-                "ends_at = MIN(COALESCE(ends_at, ?), ?) "
-                "WHERE competition_id = ? AND status = 'running'",
-                (now, now, now, comp_id),
-            )
-            self._conn.execute(
-                "UPDATE run_slots SET status = 'finished' "
-                "WHERE competition_id = ? AND status = 'running'",
-                (comp_id,),
-            )
+            if cur.rowcount:
+                self._conn.execute(
+                    "UPDATE players SET status = 'finished', finished_at = ?, "
+                    "ends_at = MIN(COALESCE(ends_at, ?), ?) "
+                    "WHERE competition_id = ? AND status = 'running'",
+                    (now, now, now, comp_id),
+                )
+                self._conn.execute(
+                    "UPDATE run_slots SET status = 'finished' "
+                    "WHERE competition_id = ? AND status = 'running'",
+                    (comp_id,),
+                )
             self._commit()
             return cur.rowcount == 1
 
diff --git a/engine/store_players.py b/engine/store_players.py
index 75b42da..1711e8b 100644
--- a/engine/store_players.py
+++ b/engine/store_players.py
@@ -395,7 +395,8 @@ class PlayersMixin:
             out.setdefault(r["player_id"], []).append((r["handle"], r["added_at"]))
         return out
 
-    def update_player(self, player_id: str, **fields) -> None:
+    def update_player(self, player_id: str, expected_status: Optional[str] = None,
+                      **fields) -> bool:
         allowed = {"status", "join_code_hash", "join_code_plain",
                    "join_code_expires_at", "started_at",
                    "ends_at", "finished_at", "box_id", "claim_url", "claim_uid",
@@ -412,17 +413,21 @@ class PlayersMixin:
             sets.append(f"{k} = ?")
             vals.append(v)
         if not sets:
-            return
+            return False
+        where = "player_id = ?"
         vals.append(player_id)
+        if expected_status is not None:
+            where += " AND status = ?"
+            vals.append(expected_status)
         with self._lock:
             try:
                 with self._savepoint():
-                    self._conn.execute(
-                        f"UPDATE players SET {', '.join(sets)} WHERE player_id = ?", vals
+                    cur = self._conn.execute(
+                        f"UPDATE players SET {', '.join(sets)} WHERE {where}", vals
                     )
                     mirrored = {key: value for key, value in fields.items()
                                 if key.startswith("claim_") and key in allowed}
-                    if mirrored:
+                    if mirrored and cur.rowcount:
                         primary = self._conn.execute(
                             "SELECT rs.slot_id FROM run_slots rs JOIN competitions c "
                             "ON c.id = rs.competition_id AND c.scenario_name = rs.scenario_name "
@@ -439,6 +444,7 @@ class PlayersMixin:
                     raise JoinCodeCollision() from exc
                 raise
             self._commit()
+            return cur.rowcount == 1
 
     def set_player_claim(self, player_id: str, url: Optional[str],
                          uid: Optional[str] = None, ticket: Optional[str] = None,
@@ -585,8 +591,15 @@ class PlayersMixin:
             )
             self._commit()
 
-    def set_player_status(self, player_id: str, status: str) -> None:
-        self.update_player(player_id, status=status)
+    def set_player_status(self, player_id: str, status: str,
+                          expected: Optional[str] = None) -> bool:
+        """Set a seat status, optionally only if it still has ``expected``.
+
+        Admin actions use the expected value to make a stale disqualify and
+        reinstate request resolve to one winner instead of both overwriting the
+        other's decision.
+        """
+        return self.update_player(player_id, status=status, expected_status=expected)
 
     def release_player_box(self, player_id: str,
                            now: Optional[float] = None,
diff --git a/engine/sweeper.py b/engine/sweeper.py
index b41a57f..652ef94 100644
--- a/engine/sweeper.py
+++ b/engine/sweeper.py
@@ -171,10 +171,19 @@ def _sweep_one(store: Store, comp: CompetitionRecord, server_secret: bytes,
             last, att = target.claim_last_attempt_at, target.claim_attempts
             if slot is not None and slot.status == "reclaiming":
                 if now - (last or 0) >= _retry_backoff(att):
-                    if reclaim(store, comp, p, back_url=back, slot=slot).get("ok"):
+                    if reclaim(store, comp, p, back_url=back, slot=slot,
+                               expected_url=url).get("ok"):
                         stats["retried"] += 1
                 continue
             if url:
+                if _claims_mod.claim_url_expired(target, now):
+                    # An expired reservation must not be hidden forever by the
+                    # presence of claim_url.  Pass the observed URL as a CAS
+                    # token so a concurrent reclaim cannot release a fresh VM.
+                    if reclaim(store, comp, p, back_url=back, slot=slot,
+                               expected_url=url).get("ok"):
+                        stats["retried"] += 1
+                    continue
                 if not handled_rotate:
                     handled_rotate = True
                     if rotate_code_if_needed(store, p, server_secret,
