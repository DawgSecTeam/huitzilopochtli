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
