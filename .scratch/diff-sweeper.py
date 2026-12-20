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
