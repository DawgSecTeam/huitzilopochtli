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
