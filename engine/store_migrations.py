"""Schema migration mixin for engine.store.Store."""
import json
import sqlite3
import time


class MigrationsMixin:
    """In-place SQLite schema migrations shared by Store."""

    def _table_columns(self, table: str) -> dict:
        rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {row["name"]: row for row in rows}

    def _migrate_schema(self) -> None:
        """Bring a pre-1.0 database up to the current shape in place."""
        tables = {
            row["name"] for row in self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        scenario_cols = self._table_columns("scenarios")
        if "scenarios" in tables:
            pk_cols = [name for name, row in scenario_cols.items() if row["pk"]]
            if "scenario_version" not in scenario_cols or pk_cols != [
                    "scenario_name", "scenario_version"]:
                rows = self._conn.execute(
                    "SELECT scenario_name, rubric_json, adversary_json, uploaded_at "
                    "FROM scenarios"
                ).fetchall() if scenario_cols else []
                self._conn.execute("DROP TABLE IF EXISTS scenarios__new")
                self._conn.execute(
                    "CREATE TABLE scenarios__new ("
                    "scenario_name TEXT NOT NULL, scenario_version INTEGER NOT NULL, "
                    "rubric_json TEXT NOT NULL, adversary_json TEXT NOT NULL, "
                    "uploaded_at REAL NOT NULL, "
                    "PRIMARY KEY (scenario_name, scenario_version))"
                )
                for row in rows:
                    try:
                        rubric = json.loads(row["rubric_json"])
                        version = rubric.get("scenario_version", 0)
                        if isinstance(version, bool) or not isinstance(version, int) or version < 0:
                            version = 0
                    except (ValueError, TypeError, AttributeError):
                        version = 0
                    self._conn.execute(
                        "INSERT OR REPLACE INTO scenarios__new "
                        "(scenario_name, scenario_version, rubric_json, "
                        "adversary_json, uploaded_at) VALUES (?, ?, ?, ?, ?)",
                        (row["scenario_name"], version, row["rubric_json"],
                         row["adversary_json"], row["uploaded_at"]),
                    )
                self._conn.execute("DROP TABLE scenarios")
                self._conn.execute("ALTER TABLE scenarios__new RENAME TO scenarios")

        score_cols = self._table_columns("scores")
        if score_cols and "first_scored_at" not in score_cols:
            self._conn.execute(
                "ALTER TABLE scores ADD COLUMN first_scored_at REAL NOT NULL DEFAULT 0"
            )
            self._conn.execute(
                "UPDATE scores SET first_scored_at = updated_at WHERE first_scored_at = 0"
            )

        adv_cols = self._table_columns("adversary_log")
        if adv_cols:
            for column, decl in (
                ("fire_time", "REAL"),
                ("affects_check", "TEXT"),
                ("restored_at", "REAL"),
            ):
                if column not in adv_cols:
                    self._conn.execute(
                        f"ALTER TABLE adversary_log ADD COLUMN {column} {decl}"
                    )

        for table, columns in (
            ("competitions", (
                # Pool identity is stored, not just the code: teardown must match this
                # competition's pool exactly, never by slug prefix.
                ("workshop_pool_name", "TEXT"),
                ("auto_end", "INTEGER NOT NULL DEFAULT 0"),
                ("scheduled_end_at", "REAL"),
                ("paused_at", "REAL"),
                ("pause_state", "TEXT NOT NULL DEFAULT 'none'"),
                ("pause_error", "TEXT"),
                ("pause_total_s", "REAL NOT NULL DEFAULT 0"),
            )),
            ("boxes", (("competition_id", "TEXT"), ("player_id", "TEXT"))),
            ("scores", (
                ("hardening_points", "INTEGER NOT NULL DEFAULT 0"),
                ("service_points", "INTEGER NOT NULL DEFAULT 0"),
                ("forensics_points", "INTEGER NOT NULL DEFAULT 0"),
                ("score_json", "TEXT"),
                ("ungraded_count", "INTEGER NOT NULL DEFAULT 0"),
            )),
            ("scenarios", (
                ("services_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("pool_json", "TEXT"),
            )),
            ("sla_state", (
                ("last_observed_at", "REAL NOT NULL DEFAULT 0"),
                ("last_changed_at", "REAL NOT NULL DEFAULT 0"),
                ("history_json", "TEXT NOT NULL DEFAULT '[]'"),
            )),
            ("enrollment_tokens", (
                ("competition_id", "TEXT"), ("player_id", "TEXT"),
            )),
            ("players", (
                ("join_code_plain", "TEXT"),
                ("claim_error", "TEXT"),
                ("claim_attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("claim_last_attempt_at", "REAL"),
                ("claim_last_poll_at", "REAL"),
                ("box_released_at", "REAL"),
                ("pause_offset_s", "REAL NOT NULL DEFAULT 0"),
            )),
            ("competitions", (("leaderboard_hidden", "INTEGER NOT NULL DEFAULT 0"),)),
        ):
            cols = self._table_columns(table)
            if not cols:
                continue
            for column, decl in columns:
                if column not in cols:
                    self._conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN {column} {decl}"
                    )

        # A team is still exactly one player seat: seats, clocks, pools and
        # scoring are untouched; team_members is only the seat's named roster.
        for table, columns in (
            ("players", (
                ("team_token_hash", "TEXT"),
                ("team_token_plain", "TEXT"),
            )),
            ("competitions", (
                ("max_team_members", "INTEGER NOT NULL DEFAULT 10"),
                ("separate_team_networks", "INTEGER NOT NULL DEFAULT 0"),
            )),
            ("competition_pools", (
                ("pool_spec_json", "TEXT"),
                ("owned", "INTEGER NOT NULL DEFAULT 1"),
            )),
            ("run_slots", (
                ("claim_vmid", "INTEGER"),
                ("network_attached_at", "REAL"),
                ("network_error", "TEXT"),
            )),
        ):
            cols = self._table_columns(table)
            if not cols:
                continue
            for column, decl in columns:
                if column not in cols:
                    self._conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN {column} {decl}"
                    )

        # Self-serve joins dedup on a normalized handle; rebuild the
        # exact-string team_members shape in place, norms computed here.
        tm_cols = self._table_columns("team_members")
        if tm_cols and "handle_norm" not in tm_cols:
            rows = self._conn.execute(
                "SELECT player_id, handle, added_at FROM team_members"
            ).fetchall()
            self._conn.execute("DROP TABLE team_members")
            self._conn.execute(
                "CREATE TABLE team_members ("
                "player_id TEXT NOT NULL, handle TEXT NOT NULL, "
                "handle_norm TEXT NOT NULL, added_at REAL NOT NULL, "
                "PRIMARY KEY (player_id, handle_norm))"
            )
            for row in rows:
                self._conn.execute(
                    "INSERT OR IGNORE INTO team_members "
                    "(player_id, handle, handle_norm, added_at) "
                    "VALUES (?, ?, ?, ?)",
                    (row["player_id"], row["handle"],
                     normalize_name(row["handle"]), row["added_at"]),
                )

        # Every existing competition/player/pool fact is ALSO a one-entry
        # lineup, one slot, one pin; written idempotently because this runs on
        # every open.
        self._conn.execute(
            "INSERT INTO competition_scenarios "
            "(competition_id, scenario_name, scenario_version, position) "
            "SELECT c.id, c.scenario_name, c.scenario_version, 0 "
            "FROM competitions c WHERE NOT EXISTS "
            "(SELECT 1 FROM competition_scenarios cs "
            " WHERE cs.competition_id = c.id)"
        )
        self._conn.execute(
            "INSERT INTO run_slots (slot_id, player_id, competition_id, "
            "scenario_name, scenario_version, box_id, status, bound_at, "
            "box_released_at, claim_url, claim_uid, claim_ticket, "
            "claim_expires_at, claim_error, claim_attempts, "
            "claim_last_attempt_at, claim_last_poll_at) "
            "SELECT lower(hex(randomblob(16))), p.player_id, p.competition_id, "
            "c.scenario_name, c.scenario_version, p.box_id, p.status, "
            "p.started_at, p.box_released_at, p.claim_url, p.claim_uid, "
            "p.claim_ticket, p.claim_expires_at, p.claim_error, "
            "p.claim_attempts, p.claim_last_attempt_at, p.claim_last_poll_at "
            "FROM players p JOIN competitions c ON c.id = p.competition_id "
            "WHERE NOT EXISTS (SELECT 1 FROM run_slots rs "
            "                  WHERE rs.player_id = p.player_id)"
        )
        self._conn.execute(
            "INSERT INTO competition_pools (competition_id, scenario_name, "
            "pool_code, pool_name, pinned_at) "
            "SELECT c.id, c.scenario_name, c.workshop_pool_code, "
            "c.workshop_pool_name, c.created_at FROM competitions c "
            "WHERE c.workshop_pool_code IS NOT NULL AND NOT EXISTS "
            "(SELECT 1 FROM competition_pools cp "
            " WHERE cp.competition_id = c.id)"
        )

        # Earlier multi-box engines mirrored the first bound box alongside
        # its lineup's primary claim. Restore the true primary VM mirror.
        self._conn.execute(
            "UPDATE players AS p SET box_id = ("
            "SELECT rs.box_id FROM run_slots rs JOIN competitions c ON c.id = rs.competition_id "
            "WHERE rs.player_id = p.player_id AND rs.scenario_name = c.scenario_name) "
            "WHERE (SELECT COUNT(*) FROM competition_scenarios cs "
            "WHERE cs.competition_id = p.competition_id) > 1"
        )

        # Free a removed player's name for a future join: the unique index
        # includes removed rows, so the tombstone is suffixed with the player id.
        self._conn.execute(
            "UPDATE players SET display_name_norm = display_name_norm "
            "|| char(31) || player_id "
            "WHERE status = 'removed' "
            "AND instr(display_name_norm, char(31)) = 0"
        )

        # A join code must resolve to exactly one player -- a collision would
        # bind a box to another competition's player. Dedupe, then index.
        dupes = self._conn.execute(
            "SELECT join_code_hash FROM players "
            "WHERE join_code_hash IS NOT NULL "
            "GROUP BY join_code_hash HAVING COUNT(*) > 1"
        ).fetchall()
        for row in dupes:
            keep = self._conn.execute(
                "SELECT player_id FROM players WHERE join_code_hash = ? "
                "ORDER BY joined_at DESC, rowid DESC LIMIT 1",
                (row["join_code_hash"],),
            ).fetchone()
            self._conn.execute(
                "UPDATE players SET join_code_hash = NULL, join_code_plain = NULL, "
                "join_code_expires_at = NULL "
                "WHERE join_code_hash = ? AND player_id <> ?",
                (row["join_code_hash"], keep["player_id"]),
            )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_players_join_code "
            "ON players(join_code_hash) WHERE join_code_hash IS NOT NULL"
        )

        # A team token must resolve to exactly one seat, so constrain it the
        # same way (dedupe-then-index keeps the ALTER path safe).
        dupes = self._conn.execute(
            "SELECT team_token_hash FROM players "
            "WHERE team_token_hash IS NOT NULL "
            "GROUP BY team_token_hash HAVING COUNT(*) > 1"
        ).fetchall()
        for row in dupes:
            keep = self._conn.execute(
                "SELECT player_id FROM players WHERE team_token_hash = ? "
                "ORDER BY joined_at DESC, rowid DESC LIMIT 1",
                (row["team_token_hash"],),
            ).fetchone()
            self._conn.execute(
                "UPDATE players SET team_token_hash = NULL, "
                "team_token_plain = NULL "
                "WHERE team_token_hash = ? AND player_id <> ?",
                (row["team_token_hash"], keep["player_id"]),
            )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_players_team_token "
            "ON players(team_token_hash) WHERE team_token_hash IS NOT NULL"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_boxes_competition "
            "ON boxes(competition_id)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_boxes_player "
            "ON boxes(player_id)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_log_competition "
            "ON audit_log(competition_id)"
        )

