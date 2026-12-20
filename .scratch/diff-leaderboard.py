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
