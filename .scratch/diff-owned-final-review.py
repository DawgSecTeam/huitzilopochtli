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
diff --git a/engine/routes/public.py b/engine/routes/public.py
index d7ac8cd..d5c8783 100644
--- a/engine/routes/public.py
+++ b/engine/routes/public.py
@@ -11,6 +11,45 @@ from urllib.parse import parse_qs, urlsplit
 from engine import claims, competition, web, workshop
 
 
+def _verify_seat_recovery_code(server_secret: bytes, player_id: str,
+                               credential: bytes, now: float) -> bool:
+    """Verify against one explicit UTC-day window, including its boundary."""
+    expected = claims.seat_recovery_code(server_secret, player_id, now=now)
+    return hmac.compare_digest(expected.encode("ascii"), credential)
+
+
+def _form_text(form: dict, key: str) -> str:
+    """Return a form value only when it is safe for SQLite and UTF-8 HTML."""
+    try:
+        value = str(form.get(key, ""))
+        value.encode("utf-8")
+        return value
+    except Exception:
+        # JSON decoders can produce lone UTF-16 surrogates.  Treat them like
+        # malformed form input rather than letting a later bind or render drop
+        # the connection with UnicodeEncodeError.
+        return ""
+
+
+def _check_claims_csrf(server_secret: bytes, player_id: str, token) -> bool:
+    """Coerce array-like tokens and turn decoding/comparison errors into a miss."""
+    if not token:
+        return False
+    try:
+        return claims.check_csrf(server_secret, player_id, str(token))
+    except Exception:
+        return False
+
+
+def _public_console_link(record, player_id: str, scenario_name=None):
+    """Return a revision link only while the portal reservation is valid."""
+    if claims.claim_url_expired(record):
+        return None
+    url = (record.get("claim_url") if isinstance(record, dict)
+           else record.claim_url)
+    return claims.console_link(player_id, url, scenario_name)
+
+
 class PublicRoutesMixin:
     """Public player-facing routes (join, recover, claim status, team, leave)."""
 
@@ -80,16 +119,18 @@ class PublicRoutesMixin:
     def _player_box_links(self, comp, player):
         boxes = competition.seat_boxes_view(self.store, comp, player)
         for box in boxes:
-            box["claim_url"] = claims.console_link(player.player_id, box["claim_url"],
-                                                   box["scenario_name"])
+            box["claim_url"] = _public_console_link(
+                box, player.player_id, box["scenario_name"])
             box.pop("claim_uid", None)
+            box.pop("claim_expires_at", None)
         return boxes
 
     def _render_player_run(self, comp, player, query: str, *, admin: bool) -> None:
         csrf = claims.player_csrf(self.server_secret, player.player_id)
         fragment = parse_qs(query).get("frag", [""])[0]
         boxes = self._player_box_links(comp, player)
-        view_player = replace(player, claim_url=claims.console_link(player.player_id, player.claim_url))
+        view_player = replace(
+            player, claim_url=_public_console_link(player, player.player_id))
         if fragment == "player-boxes":
             # Claim data is written by the claim worker and the sweeper.
             # A browser refresh should never wait on a portal request.
@@ -130,7 +171,7 @@ class PublicRoutesMixin:
                 "player_id": player.player_id, "name": player.display_name,
                 "status": player.status, "box_id": player.box_id,
                 "started_at": player.started_at, "ends_at": player.ends_at,
-                "claim_url": claims.console_link(player.player_id, player.claim_url),
+                "claim_url": _public_console_link(player, player.player_id),
             },
             "competition": competition.public_competition_payload(self.store, comp)
             if comp else None,
@@ -160,7 +201,7 @@ class PublicRoutesMixin:
             "competition_slug": comp.slug if comp else None,
         }
         payload.update(claims.describe(player))
-        payload["claim_url"] = claims.console_link(player.player_id, player.claim_url)
+        payload["claim_url"] = _public_console_link(player, player.player_id)
         if comp is not None:
             boxes = self._player_box_links(comp, player)
             if boxes:
@@ -173,7 +214,7 @@ class PublicRoutesMixin:
                 or (self._verified_player_id() != player_id and not is_admin)):
             self._send_html(403, web.error_page(403, "Player session required", "", "/"))
             return
-        if self._rate_limited():
+        if self._rate_limited("console-open"):
             return
         player = self.store.get_player(player_id)
         comp = self.store.get_competition(player.competition_id) if player else None
@@ -192,25 +233,28 @@ class PublicRoutesMixin:
         slot = self.store.get_run_slot(player_id, scenario_name)
         target = slot or (player if scenario_name == comp.scenario_name else None)
         revision = (params.get("claim") or [None])[0]
-        link = claims.console_link(player_id, target.claim_url) if target else None
+        link = _public_console_link(target, player_id) if target else None
         if revision and (not link or parse_qs(urlsplit(link).query).get("claim") != [revision]):
             self._send_html(410, web.error_page(410, "This VM link was replaced", "", back))
             return
         end = competition.effective_run_end(comp, player)
         now = time.time()
         access_end = max(player.finished_at or 0.0, end or 0.0) + claims.post_run_grace_s()
-        if (target is None or not target.claim_url or target.box_released_at is not None
+        if (target is None or not target.claim_url
+                or claims.claim_url_expired(target, now)
+                or target.box_released_at is not None
                 or target.status in ("releasing", "reclaiming")
                 or (comp.scheduled_end_at is not None and now >= comp.scheduled_end_at)
                 or (end is not None and now >= access_end)):
             self._send_html(410, web.error_page(410, "VM unavailable", "", back))
             return
-        base, _secret = claims.config()
+        base, secret = claims.config()
         if not base:
             self._send_html(503, web.error_page(503, "Workshop unavailable", "", back))
             return
         try:
-            result = workshop.open_vm(base, target.claim_uid) if target.claim_uid else {}
+            result = workshop.open_vm(
+                base, target.claim_uid, secret=secret) if target.claim_uid else {}
         except workshop.WorkshopError as exc:
             # Older Workshop releases supplied a short-lived console URL directly.
             if getattr(exc, "status", None) != 405:
@@ -226,18 +270,13 @@ class PublicRoutesMixin:
         current_comp = self.store.get_competition(comp.id)
         if (not current or current.claim_uid != target.claim_uid
                 or current.claim_url != target.claim_url
+                or claims.claim_url_expired(current)
                 or current.status in ("releasing", "reclaiming") or not current_comp
                 or current_comp.status != "live"
                 or (self._verified_player_id() != player_id and not is_admin)):
             self._send_html(410, web.error_page(410, "VM unavailable", "", back))
             return
-        try:
-            parsed = urlsplit(url) if isinstance(url, str) else None
-            valid = (parsed is not None and parsed.scheme in ("https", "http")
-                     and parsed.hostname and not any(ord(ch) < 32 for ch in url))
-        except ValueError:
-            valid = False
-        if not valid:
+        if not workshop.valid_console_url(base, url):
             self._send_html(502, web.error_page(502, "Could not open the VM", "", back))
             return
         self._redirect(url)
@@ -255,13 +294,13 @@ class PublicRoutesMixin:
         except Exception:
             self._send_json(400, {"error": "malformed form"})
             return
-        if not claims.check_csrf(self.server_secret, player_id, form.get("csrf")):
+        if not _check_claims_csrf(self.server_secret, player_id, form.get("csrf")):
             self._send_json(403, {"error": "invalid csrf token"})
             return
         comp = self.store.get_competition(player.competition_id)
         back = claims._back_url(comp, self._public_base()) if comp else ""
         slot = None
-        wanted = str(form.get("scenario", "") or "")
+        wanted = _form_text(form, "scenario")
         if wanted and comp is not None:
             slot = self.store.get_run_slot(player_id, wanted)
             if slot is None:
@@ -270,7 +309,18 @@ class PublicRoutesMixin:
         result = claims.reclaim(self.store, comp, player, back_url=back,
                                 slot=slot, expected_url=form.get("expected_url"))
         if result.get("url"):
-            result["url"] = claims.console_link(player_id, result["url"], wanted or None)
+            # ``reclaim`` may return a portal URL while another request has
+            # already replaced the reservation.  Re-read the mirror/slot and
+            # only publish a revision link for the row that was actually
+            # stored; an expired portal URL must not be offered again here.
+            fresh = self.store.get_player(player_id)
+            target = (claims._claim_slot(self.store, comp, fresh, slot)
+                      if fresh is not None and comp is not None else None)
+            if target is None or target.claim_url != result["url"]:
+                result["url"] = None
+            else:
+                result["url"] = _public_console_link(
+                    target, player_id, wanted or None)
         self.store.add_audit(
             "player", "claim_reclaim", comp.id if comp else None, player_id,
             details_json=json.dumps({"ok": bool(result.get("ok")),
@@ -292,7 +342,7 @@ class PublicRoutesMixin:
         self._redirect(run_url)
 
     def _handle_public_join(self, slug: str) -> None:
-        if self._rate_limited():
+        if self._rate_limited("public-join"):
             return
         if not self._same_origin_post():
             self._send_html(403, web.error_page(
@@ -316,7 +366,7 @@ class PublicRoutesMixin:
                 return
             self._send_html(409, web.join_form_page(comp, blocked_comp=current))
             return
-        name = str(form.get("name", ""))
+        name = _form_text(form, "name")
         # The cookie is the primary identity, but a cleared cookie must not
         # turn one person into two competitors: while a name is live in an
         # active run it cannot be reused elsewhere.
@@ -349,7 +399,11 @@ class PublicRoutesMixin:
         player, _code, error = competition.create_player_with_code(
             self.store, comp, name, self.server_secret)
         if error:
-            self._send_html(400, web.join_form_page(comp, error, submitted_name=name))
+            status = (409 if error ==
+                      "That name is already in use in another live competition."
+                      else 400)
+            self._send_html(status, web.join_form_page(
+                comp, error, submitted_name=name))
             return
         self.store.add_audit("player", "join_reserved", comp.id, player.player_id,
                              details_json=json.dumps({"name": player.display_name}),
@@ -367,7 +421,7 @@ class PublicRoutesMixin:
         })
 
     def _handle_public_recover(self, slug: str) -> None:
-        if self._rate_limited():
+        if self._rate_limited("public-recover"):
             return
         if not self._same_origin_post():
             self._send_html(403, web.error_page(
@@ -389,8 +443,8 @@ class PublicRoutesMixin:
             form = self._read_form()
         except Exception:
             form = {}
-        name = str(form.get("name", ""))
-        credential = str(form.get("recovery_code", "")).strip().lower().encode("utf-8")
+        name = _form_text(form, "name")
+        credential = _form_text(form, "recovery_code").strip().lower().encode("utf-8")
         cookie = None
         with self.store.atomic():
             seated, current = self._current_player()
@@ -398,8 +452,9 @@ class PublicRoutesMixin:
                     and competition.validate_display_name(name) is None):
                 other = self.store.find_active_player_by_name(competition.normalize_name(name))
                 if other is not None and other.competition_id == comp.id:
-                    expected = claims.seat_recovery_code(self.server_secret, other.player_id)
-                    if hmac.compare_digest(expected.encode(), credential):
+                    if _verify_seat_recovery_code(
+                            self.server_secret, other.player_id, credential,
+                            time.time()):
                         self.store.revoke_captain_sessions(other.player_id)
                         cookie = self._player_cookie_header(other.player_id)
                         self.store.add_audit(
@@ -426,7 +481,8 @@ class PublicRoutesMixin:
         recovery_code = ""
         if (session == (player.player_id, None)
                 and os.environ.get("HUITZILOPOCHTLI_DISABLE_NAME_RECOVERY") != "1"):
-            recovery_code = claims.seat_recovery_code(self.server_secret, player.player_id)
+            recovery_code = claims.seat_recovery_code(
+                self.server_secret, player.player_id, now=time.time())
         return {"team_members": self.store.list_team_members(player.player_id),
                 "team_url": url, "recovery_code": recovery_code}
 
@@ -490,7 +546,7 @@ class PublicRoutesMixin:
         """POST /c/<slug>/team/<token>: the landing page's name form. The link is
         the credential (128-bit, HMAC-hashed server-side); the CSRF token is derived
         from the seat it resolves to."""
-        if self._rate_limited():
+        if self._rate_limited("team-join"):
             return
         if not self._same_origin_post():
             self._send_html(403, web.error_page(
@@ -537,13 +593,13 @@ class PublicRoutesMixin:
         except Exception:
             form = {}
         csrf = claims.player_csrf(self.server_secret, player.player_id)
-        if not claims.check_csrf(self.server_secret, player.player_id,
-                                 form.get("csrf")):
+        if not _check_claims_csrf(self.server_secret, player.player_id,
+                                  form.get("csrf")):
             self._send_html(403, web.error_page(
                 403, "Invalid CSRF token",
                 "Go back, reload the page, and try again.", "/"))
             return
-        raw_name = str(form.get("name", ""))
+        raw_name = _form_text(form, "name")
         handle = competition.validate_member_handle(raw_name)
         if handle is None:
             self._send_html(400, web.team_join_page(
@@ -596,23 +652,34 @@ class PublicRoutesMixin:
                 or not competition.is_active_player(player, current)):
             self._redirect("/")
             return
+        session = self._player_session()
+        if session != (player.player_id, None):
+            # Member sessions have handle_norm populated. Only a captain
+            # session may rotate the shared link or change team membership.
+            self._send_html(403, web.error_page(
+                403, "Captain access required",
+                "Only the team captain can manage the team link and members.",
+                f"/c/{comp.slug}/me"))
+            return
         try:
             form = self._read_form()
         except Exception:
             form = {}
-        if not claims.check_csrf(self.server_secret, player.player_id,
-                                 form.get("csrf")):
+        if not _check_claims_csrf(self.server_secret, player.player_id,
+                                  form.get("csrf")):
             self._send_html(403, web.error_page(
                 403, "Invalid CSRF token",
                 "Go back, reload the page, and try again.",
                 f"/c/{comp.slug}/me"))
             return
         action = form.get("action")
-        handle = competition.validate_member_handle(str(form.get("handle", "")))
+        handle = competition.validate_member_handle(_form_text(form, "handle"))
         with self.store.atomic():
             fresh, current = self._current_player()
+            session = self._player_session()
             if (fresh is None or fresh.player_id != player.player_id
-                    or not competition.is_active_player(fresh, current)):
+                    or not competition.is_active_player(fresh, current)
+                    or session != (fresh.player_id, None)):
                 changed = False
             elif action == "rotate":
                 changed = competition.rotate_team_token(self.store, fresh, self.server_secret)
@@ -651,8 +718,8 @@ class PublicRoutesMixin:
             form = self._read_form()
         except Exception:
             form = {}
-        if not claims.check_csrf(self.server_secret, player.player_id,
-                                 form.get("csrf")):
+        if not _check_claims_csrf(self.server_secret, player.player_id,
+                                  form.get("csrf")):
             self._send_html(403, web.error_page(
                 403, "Invalid CSRF token",
                 "Go back, reload the page, and try again.", "/"))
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
diff --git a/engine/workshop.py b/engine/workshop.py
index 34a0ac1..29851e1 100644
--- a/engine/workshop.py
+++ b/engine/workshop.py
@@ -1,9 +1,14 @@
 """Minimal stdlib client for workshop-vm-distribution's claim API. The engine
 asks the portal to claim a VM and gets a Guacamole URL back; it never
 receives Proxmox credentials."""
+import ipaddress
 import json
+import os
+import queue
+import threading
 import time
 import urllib.error
+import urllib.parse
 import urllib.request
 from typing import Optional
 
@@ -16,10 +21,257 @@ class WorkshopError(Exception):
 #: check answers urllib's default "Python-urllib/x" User-Agent with HTTP 403
 #: (error 1010). Identify the engine by name on every call.
 USER_AGENT = "huitzilopochtli-engine/1.0"
+MAX_RESPONSE_BYTES = 4 * 1024 * 1024
+_MAX_JSON_DEPTH = 128
 
+# Keep the original callable so tests and embedders can monkeypatch urlopen
+# without also having to provide a complete OpenerDirector.  Real calls use a
+# private opener below; monkeypatched calls retain their original contract.
+_STDLIB_URLOPEN = urllib.request.urlopen
 
-def _call(base_url: str, method: str, path: str, body: Optional[dict] = None,
-          timeout: float = 15.0, headers: Optional[dict] = None) -> dict:
+
+def _origin(url: str) -> tuple:
+    """Return a normalized ``(scheme, hostname, port)`` origin tuple."""
+    try:
+        parsed = urllib.parse.urlsplit(url)
+        port = parsed.port
+    except (TypeError, ValueError):
+        return ("", "", None)
+    scheme = parsed.scheme.lower()
+    if port is None:
+        port = {"https": 443, "http": 80}.get(scheme)
+    return (scheme, (parsed.hostname or "").lower(), port)
+
+
+def _loopback(hostname: Optional[str]) -> bool:
+    if not hostname:
+        return False
+    if hostname.lower() == "localhost":
+        return True
+    try:
+        return ipaddress.ip_address(hostname).is_loopback
+    except ValueError:
+        return False
+
+
+def _local_development_host(hostname: Optional[str]) -> bool:
+    """Retain the conventional local ``portal`` hostname used by deployers.
+
+    A single-label hostname is not a public Internet origin.  In particular,
+    the development portal is commonly addressed as ``http://portal``; keep
+    that local alias without opening HTTP to arbitrary DNS names.
+    """
+    return bool(hostname and hostname.lower() == "portal")
+
+
+def _configured_origins(variable: str) -> set:
+    return {item.strip().lower() for item in
+            os.environ.get(variable, "").split(",") if item.strip()}
+
+
+def _validate_base_url(base_url: str) -> None:
+    try:
+        parsed = urllib.parse.urlsplit(base_url)
+        parsed.port
+    except ValueError as exc:
+        raise WorkshopError(f"invalid workshop portal URL: {exc}") from exc
+    origin = _origin(base_url)
+    allowed = origin in {
+        _origin(item) for item in
+        _configured_origins("HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS")
+    }
+    if (parsed.scheme not in ("https", "http") or not parsed.hostname
+            or parsed.username is not None or parsed.password is not None
+            or parsed.query or parsed.fragment
+            or (parsed.scheme == "http"
+                and not _loopback(parsed.hostname)
+                and not _local_development_host(parsed.hostname)
+                and not allowed)):
+        raise WorkshopError(
+            "workshop portal URL must use HTTPS, loopback, or an explicitly "
+            "allowed origin")
+
+
+def valid_console_url(base_url: str, value) -> bool:
+    """Allow portal console links only on the portal or a configured origin."""
+    if not isinstance(value, str) or any(
+            ord(ch) < 32 or 0xD800 <= ord(ch) <= 0xDFFF for ch in value):
+        # Reject lone UTF-16 surrogates before a Location header is encoded.
+        return False
+    try:
+        parsed = urllib.parse.urlsplit(value)
+        parsed.port
+    except ValueError:
+        return False
+    if (parsed.scheme not in ("https", "http") or not parsed.hostname
+            or parsed.username is not None or parsed.password is not None
+            or parsed.fragment):
+        return False
+    base_origin = _origin(base_url)
+    configured = [_origin(item) for item in
+                  _configured_origins("HUITZILOPOCHTLI_CONSOLE_ALLOWED_ORIGINS")]
+    allowed = {base_origin, *configured}
+    origin = _origin(value)
+    if origin not in allowed:
+        return False
+    workshop_origins = {
+        _origin(item) for item in
+        _configured_origins("HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS")
+    }
+    allowed_http = {item for item in configured if item[0] == "http"}
+    # An explicitly allowed (or loopback) HTTP portal is itself a safe console
+    # origin; otherwise a non-loopback HTTP base would reject its own link.
+    if base_origin[0] == "http" and (
+            _loopback(base_origin[1]) or base_origin in workshop_origins):
+        allowed_http.add(base_origin)
+    return (parsed.scheme == "https" or _loopback(parsed.hostname)
+            or origin in allowed_http)
+
+
+def _json_object(raw: str):
+    def reject_constant(value):
+        raise ValueError(f"non-finite JSON number {value}")
+
+    value = json.loads(raw, parse_constant=reject_constant)
+    if not isinstance(value, (dict, list)):
+        raise ValueError("JSON response must be an object or array")
+    # Iterative so deeply nested hostile JSON cannot recurse during validation.
+    stack = [(value, 1)]
+    while stack:
+        current, level = stack.pop()
+        children = []
+        if isinstance(current, dict):
+            children = list(current.values())
+        elif isinstance(current, list):
+            children = current
+        for child in children:
+            if isinstance(child, (dict, list)):
+                if level >= _MAX_JSON_DEPTH:
+                    raise ValueError("JSON nesting is too deep")
+                stack.append((child, level + 1))
+    return value
+
+
+def _require_dict(value, operation: str) -> dict:
+    """Require the object shape consumed by a portal API operation."""
+    if not isinstance(value, dict):
+        raise WorkshopError(f"workshop returned an invalid {operation} response")
+    return value
+
+
+def _remaining(deadline: float) -> float:
+    remaining = deadline - time.monotonic()
+    if remaining <= 0:
+        raise WorkshopError("workshop portal request timed out")
+    return remaining
+
+
+def _check_deadline(deadline: float) -> None:
+    if time.monotonic() >= deadline:
+        raise WorkshopError("workshop portal request timed out")
+
+
+def _set_response_timeout(resp, deadline: float) -> None:
+    """Bound each socket operation by the *remaining* total deadline.
+
+    urllib's timeout is a per-socket-operation timeout.  Updating the socket
+    before every read is what makes a drip-fed response obey the total budget
+    rather than getting a fresh timeout for every packet.
+    """
+    try:
+        resp.fp.raw._sock.settimeout(_remaining(deadline))
+    except (AttributeError, OSError, ValueError):
+        # Test doubles and some HTTPResponse implementations do not expose the
+        # underlying socket.  The deadline is still checked between reads.
+        pass
+
+
+def _read_up_to(resp, limit: int, deadline: float) -> bytes:
+    """Read at most ``limit`` bytes while checking the total deadline.
+
+    A sized read is attempted first for real HTTP responses.  The no-argument
+    fallback keeps compatibility with the small response doubles used by the
+    existing claims tests; that fallback is deliberately read only once.
+    """
+    chunks = []
+    total = 0
+    while total < limit:
+        _check_deadline(deadline)
+        _set_response_timeout(resp, deadline)
+        try:
+            chunk = resp.read(min(65536, limit - total))
+        except TypeError:
+            chunk = resp.read()
+            if chunk:
+                chunks.append(chunk)
+                total += len(chunk)
+            break
+        if not chunk:
+            break
+        chunks.append(chunk)
+        total += len(chunk)
+    return b"".join(chunks)[:limit]
+
+
+class _WorkshopRedirectHandler(urllib.request.HTTPRedirectHandler):
+    """Reject unsafe redirects and give every redirect the remaining budget."""
+
+    def __init__(self, portal_origin: tuple, deadline: float):
+        self._portal_origin = portal_origin
+        self._deadline = deadline
+
+    @staticmethod
+    def _strip_credentials(req) -> None:
+        # HTTPRedirectHandler copies request headers by default.  Do not let a
+        # redirect (including a same-origin one) replay either credential.
+        for container in (req.headers, req.unredirected_hdrs):
+            for key in list(container):
+                if key.lower() in ("authorization", "x-huitz-secret"):
+                    del container[key]
+
+    def redirect_request(self, req, fp, code, msg, headers, newurl):
+        new = super().redirect_request(req, fp, code, msg, headers, newurl)
+        if new is None:
+            return None
+        if _origin(new.full_url) != self._portal_origin:
+            try:
+                fp.close()
+            except OSError:
+                pass
+            raise WorkshopError("workshop portal returned an unsafe redirect")
+        self._strip_credentials(new)
+        return new
+
+    def _error(self, req, fp, code, msg, headers):
+        # A POST must never be silently changed to a GET by a redirect.  Let
+        # the normal HTTPError path attach the status and bounded error body.
+        if req.get_method() == "POST":
+            raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)
+        # HTTPRedirectHandler passes req.timeout to the next opener.open();
+        # refresh it so redirects share one deadline rather than renewing it.
+        req.timeout = _remaining(self._deadline)
+        return super().http_error_302(req, fp, code, msg, headers)
+
+    # These are aliases in HTTPRedirectHandler, so overriding only
+    # http_error_302 would leave 301/303/307/308 using the stdlib behavior.
+    http_error_301 = _error
+    http_error_302 = _error
+    http_error_303 = _error
+    http_error_307 = _error
+    http_error_308 = _error
+
+
+def _open_request(req, timeout: float, handler: _WorkshopRedirectHandler):
+    # Preserve monkeypatched urlopen compatibility.  With the stdlib callable,
+    # use our opener so the redirect policy is actually enforced.
+    if urllib.request.urlopen is _STDLIB_URLOPEN:
+        return urllib.request.build_opener(handler).open(req, timeout=timeout)
+    return urllib.request.urlopen(req, timeout=timeout)
+
+
+def _call_sync(base_url: str, method: str, path: str, body: Optional[dict] = None,
+               timeout: float = 15.0, headers: Optional[dict] = None):
+    _validate_base_url(base_url)
     url = base_url.rstrip("/") + path
     data = json.dumps(body).encode("utf-8") if body is not None else None
     h = {"User-Agent": USER_AGENT}
@@ -27,29 +279,90 @@ def _call(base_url: str, method: str, path: str, body: Optional[dict] = None,
         h["Content-Type"] = "application/json"
     h.update(headers or {})
     req = urllib.request.Request(url, data=data, method=method, headers=h)
+    deadline = time.monotonic() + max(0.001, timeout)
+    handler = _WorkshopRedirectHandler(_origin(url), deadline)
     try:
-        with urllib.request.urlopen(req, timeout=timeout) as resp:
-            raw = resp.read().decode("utf-8", "replace")
+        with _open_request(req, timeout, handler) as resp:
+            _check_deadline(deadline)
+            final_url = resp.geturl() if hasattr(resp, "geturl") else url
+            if _origin(final_url) != _origin(url) or (data is not None
+                                                       and final_url != url):
+                raise WorkshopError(
+                    "workshop portal returned an unsafe redirect")
             try:
-                return json.loads(raw) if raw else {}
-            except ValueError as exc:
+                response_headers = getattr(resp, "headers", None)
+                length = (response_headers.get("Content-Length")
+                          if response_headers is not None else None)
+                parsed_length = int(length) if length is not None else None
+                if parsed_length is not None and parsed_length < 0:
+                    raise ValueError("negative Content-Length")
+            except (TypeError, ValueError, OverflowError) as exc:
                 raise WorkshopError(
-                    f"workshop portal returned non-JSON response: {exc}"
+                    f"workshop portal returned invalid Content-Length: {length}"
                 ) from exc
+            if parsed_length is not None and parsed_length > MAX_RESPONSE_BYTES:
+                raise WorkshopError("workshop portal response is too large")
+            payload = _read_up_to(resp, MAX_RESPONSE_BYTES + 1, deadline)
+            if len(payload) > MAX_RESPONSE_BYTES:
+                raise WorkshopError("workshop portal response is too large")
+            _check_deadline(deadline)
+            try:
+                result = _json_object(payload.decode("utf-8")) if payload else {}
+            except (ValueError, RecursionError) as exc:
+                raise WorkshopError(
+                    f"workshop portal returned invalid JSON: {exc}") from exc
+            _check_deadline(deadline)
+            return result
     except urllib.error.HTTPError as exc:
-        raw = exc.read().decode("utf-8", "replace")
         try:
-            parsed = json.loads(raw) if raw else {}
-        except ValueError:
+            raw = _read_up_to(exc, 65537, deadline).decode("utf-8", "replace")
+        except (urllib.error.URLError, OSError) as read_exc:
+            raise WorkshopError(
+                f"workshop portal unreachable: {read_exc}") from read_exc
+        try:
+            parsed = _json_object(raw) if raw else {}
+        except (ValueError, RecursionError):
             parsed = {}
         detail = parsed.get("detail") if isinstance(parsed, dict) else None
         err = WorkshopError(detail or f"HTTP {exc.code}")
         err.status = exc.code
         raise err from exc
     except (urllib.error.URLError, OSError) as exc:
+        reason = getattr(exc, "reason", exc)
+        if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError):
+            raise WorkshopError("workshop portal request timed out") from exc
         raise WorkshopError(f"workshop portal unreachable: {exc}") from exc
 
 
+def _call(base_url: str, method: str, path: str, body: Optional[dict] = None,
+          timeout: float = 15.0, headers: Optional[dict] = None):
+    """Run one portal exchange with a wall-clock deadline for the whole call.
+
+    Socket timeouts alone are not a total deadline: a peer can trickle bytes
+    before each individual socket timeout expires.  The worker is daemonized so
+    a slow portal cannot keep the engine process alive after this call has
+    timed out, and its result is handed back through a one-slot queue.
+    """
+    completed = queue.Queue(maxsize=1)
+
+    def run() -> None:
+        try:
+            completed.put((True, _call_sync(base_url, method, path, body,
+                                            timeout, headers)))
+        except BaseException as exc:  # hand exceptions across the thread boundary
+            completed.put((False, exc))
+
+    worker = threading.Thread(target=run, name="huitz-workshop-call", daemon=True)
+    worker.start()
+    try:
+        ok, value = completed.get(timeout=max(0.001, timeout))
+    except queue.Empty as exc:
+        raise WorkshopError("workshop portal request timed out") from exc
+    if ok:
+        return value
+    raise value
+
+
 def claim_vm(base_url: str, pool_code: str, *, code: Optional[str] = None,
              secret: Optional[str] = None, back_url: str = "",
              timeout: float = 15.0,
@@ -73,24 +386,31 @@ def claim_vm(base_url: str, pool_code: str, *, code: Optional[str] = None,
     if code and secret:
         body["prebind"] = {"code": code, "back_url": back_url}
         headers = {"X-Huitz-Secret": secret}
-    return _call(base_url, "POST", "/api/claim", body, timeout, headers)
+    result = _call(base_url, "POST", "/api/claim", body, timeout, headers)
+    return _require_dict(result, "claim")
 
 
 def push_prebind(base_url: str, uid: str, code: str, *, secret: str,
                  back_url: str = "", timeout: float = 10.0) -> dict:
-    return _call(base_url, "POST", "/api/prebind",
-                 {"uid": uid, "code": code, "back_url": back_url},
-                 timeout, headers={"X-Huitz-Secret": secret})
+    result = _call(base_url, "POST", "/api/prebind",
+                   {"uid": uid, "code": code, "back_url": back_url},
+                   timeout, headers={"X-Huitz-Secret": secret})
+    return _require_dict(result, "prebind")
 
 
 def release_vm(base_url: str, uid: str, timeout: float = 10.0) -> dict:
-    return _call(base_url, "POST", "/api/release", {"uid": uid}, timeout)
+    result = _call(base_url, "POST", "/api/release", {"uid": uid}, timeout)
+    return _require_dict(result, "release")
 
 
-def open_vm(base_url: str, uid: str, timeout: float = 45.0) -> dict:
+def open_vm(base_url: str, uid: str, timeout: float = 45.0,
+            secret: Optional[str] = None) -> dict:
     """Mint a console session without giving a browser the stable VM UID."""
     from urllib.parse import quote
-    return _call(base_url, "POST", f"/api/open/{quote(uid, safe='')}", timeout=timeout)
+    headers = {"X-Huitz-Secret": secret} if secret else None
+    result = _call(base_url, "POST", f"/api/open/{quote(uid, safe='')}",
+                   timeout=timeout, headers=headers)
+    return _require_dict(result, "open")
 
 
 def poll_ticket(base_url: str, ticket: str, *, secret: Optional[str] = None,
@@ -98,8 +418,9 @@ def poll_ticket(base_url: str, ticket: str, *, secret: Optional[str] = None,
     """GET /api/redeem/<ticket>. The secret identifies the engine so its own
     polling is not counted against the portal's per-IP rate limit."""
     headers = {"X-Huitz-Secret": secret} if secret else None
-    return _call(base_url, "GET", f"/api/redeem/{ticket}", timeout=timeout,
-                 headers=headers)
+    result = _call(base_url, "GET", f"/api/redeem/{ticket}", timeout=timeout,
+                   headers=headers)
+    return _require_dict(result, "ticket")
 
 
 def _admin_headers(admin_password: str) -> dict:
@@ -167,6 +488,7 @@ def provision_pool(base_url: str, admin_password: str, slug: str, spec: dict,
               if isinstance(p, dict)}
     result = _call(base_url, "POST", "/api/admin/provision", body, timeout,
                    headers=_admin_headers(admin_password))
+    result = _require_dict(result, "provision")
     # Another engine call may create a same-named pool concurrently, and
     # the portal deletes a config whose provision job was refused. Prefer a
     # code this call did not see before the POST.
@@ -204,9 +526,10 @@ def provision_more(base_url: str, admin_password: str, pool_code: str,
     returns the job reply; callers poll ``pool_snapshot`` for progress. The
     portal also records ``count`` as the pool's new ``vm_count``.
     """
-    return _call(base_url, "POST", "/api/admin/redeploy",
-                 {"code": pool_code, "count": int(count)}, timeout,
-                 headers=_admin_headers(admin_password))
+    result = _call(base_url, "POST", "/api/admin/redeploy",
+                   {"code": pool_code, "count": int(count)}, timeout,
+                   headers=_admin_headers(admin_password))
+    return _require_dict(result, "redeploy")
 
 
 def delete_pool(base_url: str, admin_password: str, pool_code: str,
@@ -314,9 +637,10 @@ def pause_pool(base_url: str, admin_password: str, pool_code: str, *,
     result = _call(base_url, "POST",
                    f"/api/admin/pools/{quote(pool_code, safe='')}/pause",
                    body, timeout, headers=_admin_headers(admin_password))
-    job_id = result.get("job_id") if isinstance(result, dict) else None
+    result = _require_dict(result, "pause")
+    job_id = result.get("job_id")
     if not job_id:
-        return result if isinstance(result, dict) else {}
+        return result
     job = _wait_job(base_url, admin_password, str(job_id),
                     timeout=timeout, wait_s=wait_s)
     job["pool_code"] = pool_code
@@ -339,9 +663,10 @@ def resume_pool(base_url: str, admin_password: str, pool_code: str, *,
     result = _call(base_url, "POST",
                    f"/api/admin/pools/{quote(pool_code, safe='')}/resume",
                    body, timeout, headers=_admin_headers(admin_password))
-    job_id = result.get("job_id") if isinstance(result, dict) else None
+    result = _require_dict(result, "resume")
+    job_id = result.get("job_id")
     if not job_id:
-        return result if isinstance(result, dict) else {}
+        return result
     job = _wait_job(base_url, admin_password, str(job_id),
                     timeout=timeout, wait_s=wait_s)
     job["pool_code"] = pool_code
@@ -361,6 +686,7 @@ def destroy_vms(base_url: str, admin_password: str, vmids,
     result = _call(base_url, "POST", "/api/admin/destroy",
                    {"mode": "specific", "vmids": ids}, timeout,
                    headers=_admin_headers(admin_password))
+    result = _require_dict(result, "destroy")
     job_id = result.get("job_id")
     if not job_id:
         return {"status": "done", "vmids": ids, "job_id": None}
@@ -369,6 +695,7 @@ def destroy_vms(base_url: str, admin_password: str, vmids,
     while True:
         job = _call(base_url, "GET", f"/api/admin/job/{job_id}", timeout,
                     headers=_admin_headers(admin_password))
+        job = _require_dict(job, "job")
         if job.get("status") in ("done", "error"):
             break
         if time.monotonic() >= deadline:
