"""Schema migration mixin for engine.store.Store."""
import json

from engine import audit_chain
from engine.store_records import normalize_name
from engine.store_schema import schema_table_columns


class MigrationsMixin:
    """In-place SQLite schema migrations shared by Store."""

    def _table_columns(self, table: str) -> dict:
        rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {row["name"]: row for row in rows}

    @staticmethod
    def _quoted_identifier(value: str) -> str:
        return '"' + value.replace('"', '""') + '"'

    def _heal_missing_columns(self) -> set:
        """Add every missing schema column before running shape migrations.

        Some migrations (and most queries) refer to columns directly.  Discovering
        declarations from the in-memory current schema also covers newer tables
        and columns which are not listed in the older, hand-written ALTER groups.
        """
        healed = set()
        for table, columns in schema_table_columns().items():
            actual = self._table_columns(table)
            if not actual:
                continue
            for column, metadata in columns.items():
                if column in actual:
                    continue
                column_type = metadata["type"] or "TEXT"
                declaration = column_type
                default = metadata["dflt_value"]
                if metadata["notnull"] or metadata["pk"]:
                    declaration += " NOT NULL"
                if default is not None:
                    declaration += f" DEFAULT {default}"
                elif metadata["notnull"] or metadata["pk"]:
                    # SQLite cannot add a NOT NULL column without a default to
                    # a table which already contains rows.
                    declaration += " DEFAULT " + (
                        "''" if column_type.upper() == "TEXT" else "0"
                    )
                self._conn.execute(
                    f"ALTER TABLE {self._quoted_identifier(table)} "
                    f"ADD COLUMN {self._quoted_identifier(column)} {declaration}"
                )
                healed.add((table, column))
        return healed

    def _has_unique_score_box(self) -> bool:
        """Return whether ON CONFLICT(box_id) has a usable unique key."""
        columns = self._table_columns("scores")
        if not columns:
            return False
        primary_key = [name for name, row in columns.items() if row["pk"]]
        if primary_key == ["box_id"]:
            return True
        for index in self._conn.execute("PRAGMA index_list(scores)").fetchall():
            if not index["unique"]:
                continue
            if "partial" in index.keys() and index["partial"]:
                continue
            indexed = self._conn.execute(
                f"PRAGMA index_info({self._quoted_identifier(index['name'])})"
            ).fetchall()
            if [row["name"] for row in indexed] == ["box_id"]:
                return True
        return False

    def _ensure_scores_box_key(self) -> None:
        """Add the key required by scores' ON CONFLICT(box_id) upsert.

        SQLite accepts a unique index as well as a table-level primary key for
        a conflict target.  Adding the index in place avoids rebuilding scores
        and keeps every legacy score row (and any local triggers) intact.
        """
        if not self._table_columns("scores") or self._has_unique_score_box():
            return
        # A previous migration may have left a non-unique index with this name.
        self._conn.execute("DROP INDEX IF EXISTS idx_scores_box_id")
        self._conn.execute(
            "CREATE UNIQUE INDEX idx_scores_box_id ON scores(box_id)"
        )

    def _audit_log_needs_rebuild(self) -> bool:
        columns = self._table_columns("audit_log")
        if not columns:
            return False
        id_column = columns.get("id")
        if (
            id_column is None
            or id_column["pk"] != 1
            or (id_column["type"] or "").upper() != "INTEGER"
        ):
            return True
        row = self._conn.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE type = 'table' AND name = 'audit_log'"
        ).fetchone()
        return not row or "AUTOINCREMENT" not in (row["sql"] or "").upper()

    def _audit_log_needs_chain_backfill(self) -> bool:
        """True when audit_log holds rows without chain macs (pre-H-07 history
        whose prev_mac/mac columns generic healing added as NULL)."""
        columns = self._table_columns("audit_log")
        if not columns or "mac" not in columns:
            return False
        row = self._conn.execute(
            "SELECT 1 FROM audit_log WHERE mac IS NULL OR prev_mac IS NULL "
            "LIMIT 1"
        ).fetchone()
        return row is not None

    def _rebuild_audit_log(self, columns_before: dict) -> None:
        """Replace the audit table with the current shape, re-chaining every row.

        Two conditions bring a table here: a legacy shape without the
        AUTOINCREMENT id key, or rows whose chain macs are NULL (history that
        predates H-07). The copy preserves ids when they are unique integers
        (SQLite backfills real ids in scan order otherwise) and computes a
        fresh prev_mac/mac for every row, so the tamper-evident chain covers
        pre-feature history. Rows are copied in rowid chunks to bound memory
        on large legacy tables. The old table's triggers and indexes
        disappear with the DROP; Store's deferred schema statements recreate
        them after this migration has finished copying the evidence rows.
        """
        key = self._audit_chain_key()
        id_rows = self._conn.execute("SELECT id FROM audit_log").fetchall()
        ids = [row["id"] for row in id_rows]
        preserve_ids = (
            "id" in columns_before
            and all(type(value) is int for value in ids)
            and len(set(ids)) == len(ids)
        )
        self._conn.execute("DROP TABLE IF EXISTS audit_log__new")
        self._conn.execute(
            "CREATE TABLE audit_log__new ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, "
            "competition_id TEXT, player_id TEXT, details_json TEXT, "
            "remote_addr TEXT, prev_mac TEXT, mac TEXT)"
        )
        id_column = "id, " if preserve_ids else ""
        placeholders = ("?, " if preserve_ids else "") + "?, ?, ?, ?, ?, ?, ?, ?, ?"
        insert_sql = (
            "INSERT INTO audit_log__new (" + id_column +
            "ts, actor, action, competition_id, player_id, details_json, "
            "remote_addr, prev_mac, mac) VALUES (" + placeholders + ")")
        prev_mac = audit_chain.GENESIS_MAC
        last_rowid = 0
        while True:
            chunk = self._conn.execute(
                "SELECT rowid AS _rid, id, ts, actor, action, competition_id, "
                "player_id, details_json, remote_addr FROM audit_log "
                "WHERE rowid > ? ORDER BY rowid LIMIT 2000",
                (last_rowid,)).fetchall()
            if not chunk:
                break
            batch = []
            for row in chunk:
                mac = audit_chain.chain_mac(
                    key, prev_mac, row["ts"], row["actor"], row["action"],
                    row["competition_id"], row["player_id"],
                    row["details_json"], row["remote_addr"])
                batch.append(((row["id"],) if preserve_ids else ()) + (
                    row["ts"], row["actor"], row["action"],
                    row["competition_id"], row["player_id"],
                    row["details_json"], row["remote_addr"], prev_mac, mac))
                prev_mac = mac
            self._conn.executemany(insert_sql, batch)
            last_rowid = chunk[-1]["_rid"]
        self._conn.execute("DROP TABLE audit_log")
        self._conn.execute("ALTER TABLE audit_log__new RENAME TO audit_log")

    def _migrate_schema(self) -> None:
        """Upgrade an existing database in place."""
        # Keep the pre-healing shape for migrations which must distinguish a
        # column added by generic healing from one which was already present.
        score_cols_before = self._table_columns("scores")
        audit_cols_before = self._table_columns("audit_log")
        scenario_cols_before = self._table_columns("scenarios")
        healed_columns = self._heal_missing_columns()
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
                version_column = (
                    "scenario_version"
                    if "scenario_version" in scenario_cols_before
                    else "NULL AS scenario_version"
                )
                rows = self._conn.execute(
                    "SELECT scenario_name, " + version_column + ", rubric_json, "
                    "adversary_json, uploaded_at, services_json, pool_json "
                    "FROM scenarios"
                ).fetchall() if scenario_cols else []
                self._conn.execute("DROP TABLE IF EXISTS scenarios__new")
                self._conn.execute(
                    "CREATE TABLE scenarios__new ("
                    "scenario_name TEXT NOT NULL, scenario_version INTEGER NOT NULL, "
                    "rubric_json TEXT NOT NULL, adversary_json TEXT NOT NULL, "
                    "uploaded_at REAL NOT NULL, "
                    "services_json TEXT NOT NULL DEFAULT '[]', pool_json TEXT, "
                    "PRIMARY KEY (scenario_name, scenario_version))"
                )
                for row in rows:
                    version = row["scenario_version"]
                    if version is None:
                        try:
                            rubric = json.loads(row["rubric_json"])
                            version = rubric.get("scenario_version", 0)
                        except (ValueError, TypeError, AttributeError):
                            version = 0
                    if isinstance(version, bool) or not isinstance(version, int) or version < 0:
                        version = 0
                    self._conn.execute(
                        "INSERT OR REPLACE INTO scenarios__new "
                        "(scenario_name, scenario_version, rubric_json, "
                        "adversary_json, uploaded_at, services_json, pool_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (row["scenario_name"], version, row["rubric_json"],
                         row["adversary_json"], row["uploaded_at"],
                         row["services_json"], row["pool_json"]),
                    )
                self._conn.execute("DROP TABLE scenarios")
                self._conn.execute("ALTER TABLE scenarios__new RENAME TO scenarios")

        score_cols = self._table_columns("scores")
        if score_cols and "first_scored_at" not in score_cols_before:
            # Generic healing may already have added the column.  Only issue
            # the legacy ALTER for a genuinely missing column, then backfill
            # either way so old rows receive their original score time.
            if "first_scored_at" not in score_cols:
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

        for table, columns in (
            ("players", (
                ("team_token_hash", "TEXT"),
                ("team_token_plain", "TEXT"),
            )),
            ("competitions", (
                ("max_team_members", "INTEGER NOT NULL DEFAULT 10"),
            )),
            ("competition_pools", (
                ("pool_spec_json", "TEXT"),
                ("owned", "INTEGER NOT NULL DEFAULT 1"),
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

        # Backfill normalized handles for team-member uniqueness.
        tm_cols = self._table_columns("team_members")
        if tm_cols and (
                "handle_norm" not in tm_cols
                or ("team_members", "handle_norm") in healed_columns):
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

        # Backfill lineups, slots, and pool pins for existing single-scenario competitions.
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

        # Match the players mirror to the primary slot.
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
        # SQLite cannot add a primary key or AUTOINCREMENT through ALTER TABLE.
        # Repair the two table shapes whose definitions the upsert and append
        # paths rely on after generic missing-column healing has run, and
        # re-chain any audit history that predates the H-07 mac columns.
        self._ensure_scores_box_key()
        if (self._audit_log_needs_rebuild()
                or self._audit_log_needs_chain_backfill()):
            self._rebuild_audit_log(audit_cols_before)

        # Recreate the audit triggers from the current schema: the DELETE
        # trigger gains the retention-trim gate (H-07), and CREATE TRIGGER IF
        # NOT EXISTS would otherwise keep an older definition forever. The
        # deferred schema statements run after this migration and recreate
        # them (a table rebuild above already dropped them with the table).
        self._conn.execute("DROP TRIGGER IF EXISTS audit_log_append_only_update")
        self._conn.execute("DROP TRIGGER IF EXISTS audit_log_append_only_delete")
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_log_competition "
            "ON audit_log(competition_id)"
        )

