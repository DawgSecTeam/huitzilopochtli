"""Competitions and competition-pool repository mixin."""
import json
import time
import uuid
from typing import Optional

from engine.store_records import CompetitionRecord


_UNSET = object()


class CompetitionsMixin:
    """Competition lifecycle, lineup, and pool pinning queries."""

    @staticmethod
    def _competition_from_row(row) -> CompetitionRecord:
        return CompetitionRecord(
            id=row["id"], slug=row["slug"], name=row["name"],
            scenario_name=row["scenario_name"],
            scenario_version=row["scenario_version"],
            status=row["status"], join_open=bool(row["join_open"]),
            max_players=row["max_players"], duration_s=row["duration_s"],
            max_team_members=row["max_team_members"],
            workshop_pool_code=row["workshop_pool_code"],
            workshop_pool_name=row["workshop_pool_name"],
            auto_end=bool(row["auto_end"]),
            scheduled_end_at=row["scheduled_end_at"],
            theme_json=row["theme_json"],
            join_instructions=row["join_instructions"],
            created_at=row["created_at"], started_at=row["started_at"],
            ended_at=row["ended_at"],
            leaderboard_hidden=bool(row["leaderboard_hidden"]),
            paused_at=row["paused_at"],
            pause_state=row["pause_state"] or "none",
            pause_error=row["pause_error"],
            pause_total_s=row["pause_total_s"] or 0.0,
        )

    def create_competition(self, slug: str, name: str, scenario_name: str,
                           scenario_version: int, max_players: int,
                           duration_s: int, workshop_pool_code: Optional[str] = None,
                           theme_json: Optional[str] = None,
                           join_instructions: Optional[str] = None,
                           status: str = "draft", join_open: bool = False,
                           auto_end: bool = False,
                           max_team_members: int = 10,
                           scenarios: Optional[list] = None) -> CompetitionRecord:
        comp_id = uuid.uuid4().hex
        now = time.time()
        # The lineup table is the source of truth; scenario_name/_version stay
        # its position-0 mirror (identical for a single-scenario competition).
        lineup = [(scenario_name, scenario_version)] if scenarios is None \
            else [(n, int(v)) for n, v in scenarios]
        with self._lock:
            self._conn.execute(
                "INSERT INTO competitions (id, slug, name, scenario_name, "
                "scenario_version, status, join_open, max_players, duration_s, "
                "workshop_pool_code, auto_end, theme_json, join_instructions, "
                "max_team_members, created_at, started_at, ended_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
                (comp_id, slug, name, lineup[0][0], lineup[0][1], status,
                 1 if join_open else 0, max_players, duration_s,
                 workshop_pool_code, 1 if auto_end else 0,
                 theme_json, join_instructions, max_team_members, now),
            )
            for pos, (sname, sver) in enumerate(lineup):
                self._conn.execute(
                    "INSERT INTO competition_scenarios "
                    "(competition_id, scenario_name, scenario_version, position) "
                    "VALUES (?, ?, ?, ?)", (comp_id, sname, sver, pos))
            self._commit()
        return self.get_competition(comp_id)


    def get_competition_scenarios(self, comp_id: str) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT scenario_name, scenario_version FROM competition_scenarios "
                "WHERE competition_id = ? ORDER BY position ASC", (comp_id,),
            ).fetchall()
        return [(r["scenario_name"], r["scenario_version"]) for r in rows]


    def get_competition_pool(self, comp_id: str,
                             scenario_name: str) -> Optional[tuple]:
        with self._lock:
            row = self._conn.execute(
                "SELECT pool_code, pool_name FROM competition_pools "
                "WHERE competition_id = ? AND scenario_name = ?",
                (comp_id, scenario_name),
            ).fetchone()
        return None if row is None else (row["pool_code"], row["pool_name"])

    @staticmethod
    def _pool_row_dict(row) -> dict:
        spec = None
        raw_spec = row["pool_spec_json"]
        if raw_spec:
            try:
                parsed = json.loads(raw_spec)
                if isinstance(parsed, dict) and parsed:
                    spec = parsed
            except (ValueError, TypeError):
                spec = None
        return {
            "scenario_name": row["scenario_name"],
            "pool_code": row["pool_code"],
            "pool_name": row["pool_name"],
            "pinned_at": row["pinned_at"],
            "pool_spec": spec,
            "owned": bool(row["owned"]) if row["owned"] is not None else True,
        }

    def get_competition_pool_row(self, comp_id: str,
                                 scenario_name: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT scenario_name, pool_code, pool_name, pinned_at, "
                "pool_spec_json, owned FROM competition_pools "
                "WHERE competition_id = ? AND scenario_name = ?",
                (comp_id, scenario_name),
            ).fetchone()
        return None if row is None else self._pool_row_dict(row)

    def list_competition_pool_rows(self, comp_id: str) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT cp.scenario_name, cp.pool_code, cp.pool_name, "
                "cp.pinned_at, cp.pool_spec_json, cp.owned "
                "FROM competition_pools cp "
                "LEFT JOIN competition_scenarios cs "
                "ON cs.competition_id = cp.competition_id "
                "AND cs.scenario_name = cp.scenario_name "
                "WHERE cp.competition_id = ? "
                "ORDER BY COALESCE(cs.position, 0) ASC, cp.scenario_name ASC",
                (comp_id,),
            ).fetchall()
        return [self._pool_row_dict(r) for r in rows]

    def list_competition_pools(self, comp_id: str) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT cp.scenario_name, cp.pool_code, cp.pool_name "
                "FROM competition_pools cp "
                "LEFT JOIN competition_scenarios cs "
                "ON cs.competition_id = cp.competition_id "
                "AND cs.scenario_name = cp.scenario_name "
                "WHERE cp.competition_id = ? "
                "ORDER BY COALESCE(cs.position, 0) ASC, cp.scenario_name ASC",
                (comp_id,),
            ).fetchall()
        return [(r["scenario_name"], r["pool_code"], r["pool_name"]) for r in rows]

    def pin_competition_pool(self, comp_id: str, scenario_name: str,
                             pool_code: Optional[str], pool_name: Optional[str],
                             now: Optional[float] = None,
                             owned: bool = True) -> None:
        """Pin (or clear) one lineup entry's pool; the competition-level mirror
        follows the position-0 pin. Preserves any stored pool_spec_json override."""
        now = time.time() if now is None else now
        owned_int = 1 if owned else 0
        with self._lock:
            self._conn.execute(
                "INSERT INTO competition_pools (competition_id, scenario_name, "
                "pool_code, pool_name, pinned_at, owned) VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(competition_id, scenario_name) DO UPDATE SET "
                "pool_code = excluded.pool_code, pool_name = excluded.pool_name, "
                "pinned_at = excluded.pinned_at, owned = excluded.owned",
                (comp_id, scenario_name, pool_code, pool_name, now, owned_int))
            pos = self._conn.execute(
                "SELECT position FROM competition_scenarios WHERE competition_id = ? "
                "AND scenario_name = ?", (comp_id, scenario_name)).fetchone()
            if pos is not None and pos["position"] == 0:
                self._conn.execute(
                    "UPDATE competitions SET workshop_pool_code = ?, "
                    "workshop_pool_name = ? WHERE id = ?",
                    (pool_code, pool_name, comp_id))
            self._commit()

    def set_competition_pool_spec(self, comp_id: str, scenario_name: str,
                                  spec: Optional[dict]) -> None:
        """Store or clear a per-competition pool provisioning override without
        disturbing any active pool pin."""
        raw = json.dumps(spec) if spec else None
        with self._lock:
            self._conn.execute(
                "INSERT INTO competition_pools (competition_id, scenario_name, "
                "pool_spec_json) VALUES (?, ?, ?) "
                "ON CONFLICT(competition_id, scenario_name) DO UPDATE SET "
                "pool_spec_json = excluded.pool_spec_json",
                (comp_id, scenario_name, raw))
            self._commit()

    def retire_competition_pool(self, comp_id: str, scenario_name: str) -> None:
        """Keep the old pool discoverable after a live switch or reprovision."""
        with self.atomic():
            old = self.get_competition_pool_row(comp_id, scenario_name)
            comp = self.get_competition(comp_id)
            if old and (old["pool_code"] or old["pool_name"]):
                self._conn.execute(
                    "INSERT INTO retired_competition_pools "
                    "(competition_id, scenario_name, pool_code, pool_name, pinned_at, owned) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (comp_id, scenario_name, old["pool_code"], old["pool_name"],
                     old["pinned_at"] or time.time(), int(old["owned"])))
            elif (comp and comp.scenario_name == scenario_name
                  and (comp.workshop_pool_code or comp.workshop_pool_name)):
                self._conn.execute(
                    "INSERT INTO retired_competition_pools "
                    "(competition_id, scenario_name, pool_code, pool_name, pinned_at, owned) "
                    "VALUES (?, ?, ?, ?, ?, 1)",
                    (comp_id, scenario_name, comp.workshop_pool_code,
                     comp.workshop_pool_name or f"huitz-ranked-{comp.slug}", comp.created_at))
            self.pin_competition_pool(comp_id, scenario_name, None, None)

    def retired_competition_pools(self, comp_id: str) -> list:
        with self._lock:
            return [dict(row) for row in self._conn.execute(
                "SELECT * FROM retired_competition_pools WHERE competition_id = ? ORDER BY id",
                (comp_id,))]

    def forget_retired_pool(self, pool_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM retired_competition_pools WHERE id = ?", (pool_id,))
            self._commit()

    def pool_pin_conflict(self, comp_id: str, scenario_name: str, code, name,
                          *, include_same_entry: bool = False) -> bool:
        """Detect an ambiguous owner, including pre-upgrade pins and retired pools."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT competition_id, scenario_name, pool_code, pool_name FROM competition_pools "
                "UNION SELECT competition_id, scenario_name, pool_code, pool_name "
                "FROM retired_competition_pools "
                "UNION SELECT id, scenario_name, workshop_pool_code, workshop_pool_name "
                "FROM competitions WHERE workshop_pool_code IS NOT NULL"
            )
            return any(
                (include_same_entry or (r["competition_id"], r["scenario_name"]) != (
                    comp_id, scenario_name))
                and ((code and r["pool_code"] == code) or (name and r["pool_name"] == name))
                for r in rows)

    def queue_workshop_release(self, comp_id: str, uid: str) -> None:
        with self._lock:
            self._conn.execute("INSERT OR IGNORE INTO workshop_releases VALUES (?, ?)",
                               (uid, comp_id))
            self._commit()

    def queued_workshop_releases(self, comp_id: str) -> list:
        with self._lock:
            return [row["uid"] for row in self._conn.execute(
                "SELECT uid FROM workshop_releases WHERE competition_id = ?", (comp_id,))]

    def finish_workshop_release(self, uid: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM workshop_releases WHERE uid = ?", (uid,))
            self._commit()

    def queue_workshop_ticket(self, comp_id: str, ticket: str) -> None:
        with self._lock:
            self._conn.execute("INSERT OR IGNORE INTO workshop_tickets_to_release VALUES (?, ?)",
                               (ticket, comp_id))
            self._commit()

    def queued_workshop_tickets(self, comp_id: str) -> list:
        with self._lock:
            return [row["ticket"] for row in self._conn.execute(
                "SELECT ticket FROM workshop_tickets_to_release WHERE competition_id = ?",
                (comp_id,))]

    def finish_workshop_ticket(self, ticket: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM workshop_tickets_to_release WHERE ticket = ?", (ticket,))
            self._commit()

    def has_pool_cleanup(self, comp_id: str) -> bool:
        with self._lock:
            return self._conn.execute(
                "SELECT 1 FROM competitions WHERE id = ? AND "
                "(workshop_pool_code IS NOT NULL OR workshop_pool_name IS NOT NULL) "
                "UNION ALL SELECT 1 FROM competition_pools WHERE competition_id = ? AND "
                "(pool_code IS NOT NULL OR pool_name IS NOT NULL) "
                "UNION ALL SELECT 1 FROM retired_competition_pools WHERE competition_id = ? "
                "UNION ALL SELECT 1 FROM workshop_releases WHERE competition_id = ? "
                "UNION ALL SELECT 1 FROM workshop_tickets_to_release WHERE competition_id = ? "
                "UNION ALL SELECT 1 FROM run_slots WHERE competition_id = ? AND "
                "(claim_uid IS NOT NULL OR claim_ticket IS NOT NULL) "
                "UNION ALL SELECT 1 FROM players WHERE competition_id = ? AND "
                "(claim_uid IS NOT NULL OR claim_ticket IS NOT NULL) LIMIT 1",
                (comp_id,) * 7).fetchone() is not None

    def get_competition(self, comp_id: str) -> Optional[CompetitionRecord]:
        with self._reader() as conn:
            row = conn.execute(
                "SELECT * FROM competitions WHERE id = ?", (comp_id,)
            ).fetchone()
        return None if row is None else self._competition_from_row(row)

    def get_competition_by_slug(self, slug: str) -> Optional[CompetitionRecord]:
        with self._reader() as conn:
            row = conn.execute(
                "SELECT * FROM competitions WHERE slug = ?", (slug,)
            ).fetchone()
        return None if row is None else self._competition_from_row(row)

    def list_competitions(self) -> list:
        with self._reader() as conn:
            rows = conn.execute(
                "SELECT * FROM competitions ORDER BY created_at DESC"
            ).fetchall()
        return [self._competition_from_row(r) for r in rows]

    def update_competition(self, comp_id: str, *, expected_statuses=None,
                           expected_scheduled_end_at=_UNSET, **fields) -> bool:
        allowed = {"slug", "name", "scenario_name", "scenario_version", "status",
                   "join_open", "max_players", "max_team_members", "duration_s",
                   "workshop_pool_code", "workshop_pool_name", "auto_end",
                   "leaderboard_hidden", "scheduled_end_at",
                   "theme_json", "join_instructions", "started_at", "ended_at",
                   "paused_at", "pause_state", "pause_error", "pause_total_s"}
        sets, vals = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            sets.append(f"{k} = ?")
            vals.append(int(v) if k in ("join_open", "auto_end",
                                        "leaderboard_hidden")
                        and isinstance(v, bool) else v)
        if not sets:
            return False
        where = "id = ?"
        vals.append(comp_id)
        if expected_statuses is not None:
            if isinstance(expected_statuses, str):
                expected_statuses = (expected_statuses,)
            placeholders = ",".join("?" for _ in expected_statuses)
            where += f" AND status IN ({placeholders})"
            vals.extend(expected_statuses)
        if expected_scheduled_end_at is not _UNSET:
            where += " AND scheduled_end_at IS ?"
            vals.append(expected_scheduled_end_at)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE competitions SET {', '.join(sets)} WHERE {where}", vals
            )
            self._commit()
            return cur.rowcount == 1

    def start_competition(self, comp_id: str) -> bool:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE competitions SET status = 'live', join_open = 1, "
                "started_at = COALESCE(started_at, ?) WHERE id = ? AND status = 'draft'",
                (now, comp_id),
            )
            self._commit()
            return cur.rowcount == 1

    def end_competition(self, comp_id: str) -> bool:
        # Drafts are end-able too: that is how an abandoned draft gets its
        # pre-deployed pool cleaned up. For a live competition this freezes the
        # runs.
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE competitions SET status = 'ended', join_open = 0, "
                "ended_at = ?, paused_at = NULL, pause_state = 'none', "
                "pause_error = NULL "
                "WHERE id = ? AND status IN ('draft', 'live')",
                (now, comp_id)
            )
            if cur.rowcount:
                self._conn.execute(
                    "UPDATE players SET status = 'finished', finished_at = ?, "
                    "ends_at = MIN(COALESCE(ends_at, ?), ?) "
                    "WHERE competition_id = ? AND status = 'running'",
                    (now, now, now, comp_id),
                )
                self._conn.execute(
                    "UPDATE run_slots SET status = 'finished' "
                    "WHERE competition_id = ? AND status = 'running'",
                    (comp_id,),
                )
            self._commit()
            return cur.rowcount == 1

    def set_join_open(self, comp_id: str, open_: bool) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE competitions SET join_open = ? WHERE id = ?",
                (1 if open_ else 0, comp_id),
            )
            self._commit()

    def set_leaderboard_hidden(self, comp_id: str, hidden: bool) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE competitions SET leaderboard_hidden = ? WHERE id = ?",
                (1 if hidden else 0, comp_id),
            )
            self._commit()
            return cur.rowcount == 1

    def delete_competition(self, comp_id: str) -> bool:
        """Remove an ended competition and its player slots (boxes and scores
        survive); returns False unless the competition is ended."""
        with self.atomic():
            row = self._conn.execute(
                "SELECT * FROM competitions WHERE id = ?", (comp_id,)
            ).fetchone()
            if row is None or row["status"] != "ended" or self.has_pool_cleanup(comp_id):
                return False
            archived = dict(row)
            archived["scenarios"] = self.get_competition_scenarios(comp_id)
            roster = self.team_members_by_competition(comp_id)
            teams = [dict(player) for player in self._conn.execute(
                "SELECT player_id, competition_id, display_name, display_name_norm, "
                "status, joined_at, started_at, ends_at, finished_at, box_id "
                "FROM players WHERE competition_id = ?", (comp_id,))]
            for team in teams:
                team["members"] = [handle for handle, _ in roster.get(team["player_id"], [])]
            self._conn.execute(
                "INSERT INTO competition_archives VALUES (?, ?, ?)",
                (comp_id, json.dumps(archived), json.dumps(teams)))
            self._conn.execute(
                "DELETE FROM player_boxes WHERE player_id IN "
                "(SELECT player_id FROM players WHERE competition_id = ?)",
                (comp_id,),
            )
            self._conn.execute(
                "DELETE FROM players WHERE competition_id = ?", (comp_id,)
            )
            # The competition's own rows go too: run slots, lineup entries, pool
            # pins (teardown anchors) and named rosters must not be orphaned.
            self._conn.execute(
                "DELETE FROM run_slots WHERE competition_id = ?", (comp_id,))
            self._conn.execute(
                "DELETE FROM competition_scenarios WHERE competition_id = ?",
                (comp_id,))
            self._conn.execute(
                "DELETE FROM competition_pools WHERE competition_id = ?",
                (comp_id,))
            self._conn.execute(
                "DELETE FROM team_members WHERE player_id NOT IN "
                "(SELECT player_id FROM players)",
            )
            self._conn.execute(
                "DELETE FROM competitions WHERE id = ?", (comp_id,)
            )
        return True

