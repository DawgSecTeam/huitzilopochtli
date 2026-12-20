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
