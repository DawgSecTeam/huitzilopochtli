"""Players, run slots, and team roster repository mixin."""
import base64
import sqlite3
import time
import uuid
from typing import Optional

from engine.store_records import (
    JoinCodeCollision,
    PlayerRecord,
    RunSlotRecord,
    normalize_name,
)


class PlayersMixin:
    """Player seat, run-slot, claim state, box binding, and team member queries."""

    @staticmethod
    def _player_from_row(row) -> PlayerRecord:
        return PlayerRecord(
            player_id=row["player_id"], competition_id=row["competition_id"],
            display_name=row["display_name"],
            display_name_norm=row["display_name_norm"], status=row["status"],
            join_code_hash=row["join_code_hash"],
            join_code_plain=row["join_code_plain"],
            join_code_expires_at=row["join_code_expires_at"],
            joined_at=row["joined_at"], started_at=row["started_at"],
            ends_at=row["ends_at"], finished_at=row["finished_at"],
            box_id=row["box_id"], claim_url=row["claim_url"],
            claim_uid=row["claim_uid"], claim_ticket=row["claim_ticket"],
            claim_expires_at=row["claim_expires_at"],
            claim_error=row["claim_error"],
            claim_attempts=row["claim_attempts"] or 0,
            claim_last_attempt_at=row["claim_last_attempt_at"],
            claim_last_poll_at=row["claim_last_poll_at"],
            box_released_at=row["box_released_at"],
            pause_offset_s=row["pause_offset_s"] or 0.0,
            team_token_hash=row["team_token_hash"],
            team_token_plain=row["team_token_plain"],
        )

    @staticmethod
    def _run_slot_from_row(row) -> RunSlotRecord:
        return RunSlotRecord(
            slot_id=row["slot_id"], player_id=row["player_id"],
            competition_id=row["competition_id"],
            scenario_name=row["scenario_name"],
            scenario_version=row["scenario_version"],
            box_id=row["box_id"], status=row["status"],
            bound_at=row["bound_at"], box_released_at=row["box_released_at"],
            claim_url=row["claim_url"], claim_uid=row["claim_uid"],
            claim_ticket=row["claim_ticket"],
            claim_expires_at=row["claim_expires_at"],
            claim_error=row["claim_error"],
            claim_attempts=row["claim_attempts"] or 0,
            claim_last_attempt_at=row["claim_last_attempt_at"],
            claim_last_poll_at=row["claim_last_poll_at"],
        )


    def create_run_slots(self, player_id: str, comp_id: str, lineup: list,
                         now: Optional[float] = None) -> list:
        now = time.time() if now is None else now
        ids = []
        with self._lock:
            for sname, sver in lineup:
                slot_id = uuid.uuid4().hex
                self._conn.execute(
                    "INSERT OR IGNORE INTO run_slots (slot_id, player_id, "
                    "competition_id, scenario_name, scenario_version, status) "
                    "VALUES (?, ?, ?, ?, ?, 'invited')",
                    (slot_id, player_id, comp_id, sname, sver))
                ids.append(slot_id)
            self._commit()
        return ids

    def get_run_slot(self, player_id: str,
                     scenario_name: str) -> Optional[RunSlotRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM run_slots WHERE player_id = ? AND scenario_name = ?",
                (player_id, scenario_name),
            ).fetchone()
        return None if row is None else self._run_slot_from_row(row)

    def list_run_slots(self, player_id: str) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT rs.*, cs.position AS position FROM run_slots rs "
                "LEFT JOIN competition_scenarios cs "
                "ON cs.competition_id = rs.competition_id "
                "AND cs.scenario_name = rs.scenario_name "
                "WHERE rs.player_id = ? "
                "ORDER BY COALESCE(cs.position, 0) ASC, rs.scenario_name ASC",
                (player_id,),
            ).fetchall()
        return [self._run_slot_from_row(r) for r in rows]

    def list_run_slots_for_competition(self, comp_id: str) -> dict:
        with self._lock:
            rows = self._conn.execute(
                "SELECT rs.*, cs.position AS position FROM run_slots rs "
                "LEFT JOIN competition_scenarios cs "
                "ON cs.competition_id = rs.competition_id "
                "AND cs.scenario_name = rs.scenario_name "
                "WHERE rs.competition_id = ? "
                "ORDER BY COALESCE(cs.position, 0) ASC, rs.scenario_name ASC",
                (comp_id,),
            ).fetchall()
        out: dict = {}
        for r in rows:
            slot = self._run_slot_from_row(r)
            out.setdefault(slot.player_id, []).append(slot)
        return out

    def get_player_slot_by_box(self, box_id: str):
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM run_slots WHERE box_id = ?", (box_id,),
            ).fetchone()
        if row is None:
            return None
        slot = self._run_slot_from_row(row)
        player = self.get_player(slot.player_id)
        return slot, player

    def update_run_slot(self, slot_id: str, **fields) -> None:
        allowed = {"box_id", "status", "bound_at", "box_released_at", "claim_url",
                   "claim_uid", "claim_ticket", "claim_expires_at", "claim_error",
                   "claim_attempts", "claim_last_attempt_at", "claim_last_poll_at"}
        sets, vals = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            sets.append(f"{k} = ?")
            vals.append(int(v) if isinstance(v, bool) else v)
        if not sets:
            return
        vals.append(slot_id)
        with self.atomic():
            self._conn.execute(
                f"UPDATE run_slots SET {', '.join(sets)} WHERE slot_id = ?", vals)
            mirrored = {key: value for key, value in fields.items()
                        if key.startswith("claim_") and key in allowed}
            if mirrored:
                sql = ", ".join(f"{key} = ?" for key in mirrored)
                self._conn.execute(
                    f"UPDATE players SET {sql} WHERE player_id = ("
                    "SELECT rs.player_id FROM run_slots rs JOIN competitions c "
                    "ON c.id = rs.competition_id AND c.scenario_name = rs.scenario_name "
                    "WHERE rs.slot_id = ?)",
                    (*mirrored.values(), slot_id))

    def set_slot_claim(self, slot_id: str, url: Optional[str],
                       uid: Optional[str] = None, ticket: Optional[str] = None,
                       expires_at: Optional[float] = None) -> None:
        self.update_run_slot(slot_id, claim_url=url, claim_uid=uid,
                             claim_ticket=ticket, claim_expires_at=expires_at)


    def count_players(self, comp_id: str, include_removed: bool = False) -> int:
        """Player slots occupying the competition's capacity; a disqualified run
        keeps its seat and only Remove frees one (§7.1)."""
        with self._lock:
            if include_removed:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM players WHERE competition_id = ?",
                    (comp_id,),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM players WHERE competition_id = ? "
                    "AND status != 'removed'", (comp_id,),
                ).fetchone()
        return int(row["n"]) if row is not None else 0

    def count_players_by_competition(self, include_removed: bool = False) -> dict:
        with self._lock:
            if include_removed:
                rows = self._conn.execute(
                    "SELECT competition_id, COUNT(*) AS n FROM players "
                    "GROUP BY competition_id"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT competition_id, COUNT(*) AS n FROM players "
                    "WHERE status != 'removed' GROUP BY competition_id"
                ).fetchall()
        return {r["competition_id"]: int(r["n"]) for r in rows}

    def count_waiting_players(self, comp_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM players WHERE competition_id = ? "
                "AND status = 'invited'", (comp_id,),
            ).fetchone()
        return int(row["n"]) if row is not None else 0

    def create_player(self, comp_id: str, display_name: str,
                      display_name_norm: str, join_code_hash: str,
                      join_code_expires_at: float,
                      join_code_plain: Optional[str] = None) -> Optional[PlayerRecord]:
        player_id = uuid.uuid4().hex
        now = time.time()
        with self._lock:
            try:
                with self._savepoint():
                    self._conn.execute(
                        "INSERT INTO players (player_id, competition_id, display_name, "
                        "display_name_norm, status, join_code_hash, join_code_plain, "
                        "join_code_expires_at, joined_at) "
                        "VALUES (?, ?, ?, ?, 'invited', ?, ?, ?, ?)",
                        (player_id, comp_id, display_name, display_name_norm,
                         join_code_hash, join_code_plain, join_code_expires_at, now),
                    )
            except sqlite3.IntegrityError as exc:
                if "join_code_hash" in str(exc):
                    raise JoinCodeCollision() from exc
                return None
            self._commit()
        return self.get_player(player_id)

    def get_player(self, player_id: str) -> Optional[PlayerRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM players WHERE player_id = ?", (player_id,)
            ).fetchone()
        return None if row is None else self._player_from_row(row)

    def get_player_by_box(self, box_id: str) -> Optional[PlayerRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM players WHERE box_id = ?", (box_id,)
            ).fetchone()
            if row is None:
                row = self._conn.execute(
                    "SELECT p.* FROM players p JOIN run_slots rs "
                    "ON rs.player_id = p.player_id WHERE rs.box_id = ? "
                    "LIMIT 1", (box_id,),
                ).fetchone()
        return None if row is None else self._player_from_row(row)

    def get_bound_box_player(self, box_id: str, public_key: bytes,
                             scenario_name: str, scenario_version: int):
        """Resolve an idempotent re-join: the (player, competition) this box
        identity is currently bound to, or None.

        Used when a join request presents a spent/unknown code: the portal
        re-runs the join command after its guest-exec window expires and the
        agent retries with the same identity, whose code cleared at first
        bind. The boxes row keeps the public key and scenario presented at
        first bind, and player_boxes marks the binding live (unbound_at NULL)
        until a release or removal, so a matching row means this exact
        identity already joined. The caller must still verify the request
        signature against the presented key -- this lookup only establishes
        that the identity claims an existing binding, never that the caller
        holds its private key. Enrollment-only boxes (no player_boxes row),
        released/removed bindings, key mismatches, and scenario mismatches
        all return None so the caller fails closed with the usual 403.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT b.public_key, b.scenario_name, b.scenario_version, "
                "pb.player_id FROM player_boxes pb "
                "JOIN boxes b ON b.box_id = pb.box_id "
                "WHERE pb.box_id = ? AND pb.unbound_at IS NULL "
                "AND b.player_id = pb.player_id",
                (box_id,),
            ).fetchone()
        if row is None:
            return None
        try:
            bound_key = base64.b64decode(row["public_key"], validate=True)
        except Exception:
            return None
        if bound_key != public_key:
            return None
        if row["scenario_name"] != scenario_name:
            return None
        if row["scenario_version"] != scenario_version:
            return None
        player = self.get_player(row["player_id"])
        if player is None:
            return None
        comp = self.get_competition(player.competition_id)
        if comp is None:
            return None
        return player, comp

    def get_player_by_join_hash(self, code_hash: str) -> Optional[PlayerRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM players WHERE join_code_hash = ?", (code_hash,)
            ).fetchone()
        return None if row is None else self._player_from_row(row)

    def find_active_player_by_name(self,
                                   display_name_norm: str) -> Optional[PlayerRecord]:
        """The player currently competing under this normalized name (one person to
        one competition), or None."""
        with self._lock:
            row = self._conn.execute(
                "SELECT p.* FROM players p JOIN competitions c "
                "ON c.id = p.competition_id "
                "WHERE p.display_name_norm = ? "
                "AND p.status IN ('invited', 'running') "
                "AND c.status = 'live' "
                "ORDER BY p.joined_at DESC LIMIT 1",
                (display_name_norm,),
            ).fetchone()
        return None if row is None else self._player_from_row(row)

    def list_players(self, comp_id: str) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM players WHERE competition_id = ? "
                "ORDER BY joined_at ASC", (comp_id,),
            ).fetchall()
        return [self._player_from_row(r) for r in rows]

    def get_player_by_team_token(self, token_hash: str
                                 ) -> Optional[PlayerRecord]:
        """The seat a shared team link resolves to; a removed seat is a tombstone
        whose link must stop resolving."""
        if not token_hash:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM players WHERE team_token_hash = ? "
                "AND status != 'removed'",
                (token_hash,),
            ).fetchone()
        return None if row is None else self._player_from_row(row)

    def add_team_member(self, player_id: str, handle: str,
                        now: Optional[float] = None,
                        max_members: Optional[int] = None) -> bool:
        """Add a named roster member; dedup on the normalized handle and the cap
        are checked atomically with the insert."""
        now = time.time() if now is None else now
        with self._lock:
            if max_members is not None:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM team_members "
                    "WHERE player_id = ?", (player_id,)).fetchone()
                if row["n"] >= max(0, max_members):
                    return False
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO team_members "
                "(player_id, handle, handle_norm, added_at) VALUES (?, ?, ?, ?)",
                (player_id, handle, normalize_name(handle), now))
            self._commit()
        return cur.rowcount > 0

    def has_team_member(self, player_id: str, handle: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM team_members WHERE player_id = ? "
                "AND handle_norm = ?",
                (player_id, normalize_name(handle))).fetchone()
        return row is not None

    def remove_team_member(self, player_id: str, handle: str) -> bool:
        with self.atomic():
            normalized = normalize_name(handle)
            cur = self._conn.execute(
                "DELETE FROM team_members WHERE player_id = ? AND handle_norm = ?",
                (player_id, normalized))
            self._conn.execute(
                "DELETE FROM player_sessions WHERE player_id = ? AND handle_norm = ?",
                (player_id, normalized))
        return cur.rowcount > 0

    def create_player_session(self, session_id: str, player_id: str,
                              handle: Optional[str], expires_at: float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO player_sessions VALUES (?, ?, ?, ?)",
                (session_id, player_id, normalize_name(handle) if handle else None,
                 expires_at))
            self._commit()

    def get_player_session(self, session_id: str) -> Optional[tuple]:
        with self._lock:
            row = self._conn.execute(
                "SELECT s.player_id, s.handle_norm FROM player_sessions s "
                "JOIN players p ON p.player_id = s.player_id "
                "WHERE s.session_id = ? AND s.expires_at > ? AND p.status != 'removed'",
                (session_id, time.time())).fetchone()
        return (row["player_id"], row["handle_norm"]) if row else None

    def revoke_captain_sessions(self, player_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM player_sessions WHERE player_id = ? AND handle_norm IS NULL",
                (player_id,))
            self._commit()

    def revoke_teammate_sessions(self, player_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM player_sessions WHERE player_id = ? AND handle_norm IS NOT NULL",
                (player_id,))
            self._commit()

    def purge_player_sessions(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM player_sessions WHERE expires_at <= ?",
                               (time.time(),))
            self._commit()

    def list_team_members(self, player_id: str) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT handle, added_at FROM team_members "
                "WHERE player_id = ? ORDER BY added_at ASC",
                (player_id,),
            ).fetchall()
        return [(r["handle"], r["added_at"]) for r in rows]

    def count_team_members(self, comp_id: str) -> dict:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tm.player_id, COUNT(*) AS n FROM team_members tm "
                "JOIN players p ON p.player_id = tm.player_id "
                "WHERE p.competition_id = ? GROUP BY tm.player_id",
                (comp_id,),
            ).fetchall()
        return {r["player_id"]: r["n"] for r in rows}

    def team_members_by_competition(self, comp_id: str) -> dict:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tm.player_id, tm.handle, tm.added_at "
                "FROM team_members tm "
                "JOIN players p ON p.player_id = tm.player_id "
                "WHERE p.competition_id = ? ORDER BY tm.added_at ASC",
                (comp_id,),
            ).fetchall()
        out: dict = {}
        for r in rows:
            out.setdefault(r["player_id"], []).append((r["handle"], r["added_at"]))
        return out

    def update_player(self, player_id: str, expected_status: Optional[str] = None,
                      **fields) -> bool:
        allowed = {"status", "join_code_hash", "join_code_plain",
                   "join_code_expires_at", "started_at",
                   "ends_at", "finished_at", "box_id", "claim_url", "claim_uid",
                   "claim_ticket", "claim_expires_at", "claim_error",
                   "claim_attempts", "claim_last_attempt_at",
                   "claim_last_poll_at", "box_released_at",
                   "pause_offset_s",
                   "display_name", "display_name_norm",
                   "team_token_hash", "team_token_plain"}
        sets, vals = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            sets.append(f"{k} = ?")
            vals.append(v)
        if not sets:
            return False
        where = "player_id = ?"
        vals.append(player_id)
        if expected_status is not None:
            where += " AND status = ?"
            vals.append(expected_status)
        with self._lock:
            try:
                with self._savepoint():
                    cur = self._conn.execute(
                        f"UPDATE players SET {', '.join(sets)} WHERE {where}", vals
                    )
                    mirrored = {key: value for key, value in fields.items()
                                if key.startswith("claim_") and key in allowed}
                    if mirrored and cur.rowcount:
                        primary = self._conn.execute(
                            "SELECT rs.slot_id FROM run_slots rs JOIN competitions c "
                            "ON c.id = rs.competition_id AND c.scenario_name = rs.scenario_name "
                            "WHERE rs.player_id = ?", (player_id,)).fetchone()
                        if primary:
                            sql = ", ".join(f"{key} = ?" for key in mirrored)
                            self._conn.execute(
                                f"UPDATE run_slots SET {sql} WHERE slot_id = ?",
                                (*mirrored.values(), primary["slot_id"]))
            except sqlite3.IntegrityError as exc:
                if "join_code_hash" in str(exc) or "team_token_hash" in str(exc):
                    # A collision on one of the seat's unique secrets; the minter retries
                    # with a fresh value.
                    raise JoinCodeCollision() from exc
                raise
            self._commit()
            return cur.rowcount == 1

    def set_player_claim(self, player_id: str, url: Optional[str],
                         uid: Optional[str] = None, ticket: Optional[str] = None,
                         expires_at: Optional[float] = None) -> None:
        self.update_player(player_id, claim_url=url, claim_uid=uid,
                           claim_ticket=ticket, claim_expires_at=expires_at)

    def bind_player_box_atomic(self, code_hash: str, box_id: str,
                               public_key: str, scenario_name: str,
                               scenario_version: int,
                               duration_s: Optional[int] = None,
                               now: Optional[float] = None):
        """Bind a box to an invited player and start the run; returns (status,
        player, competition) with status one of ok | unknown_code | expired_code |
        not_live | full | scenario_mismatch | already_joined | duplicate_box. A
        multi-scenario seat binds one box per lineup entry with the SAME one-time
        code until every slot is bound."""
        with self.atomic():
            now = time.time() if now is None else now
            player = self.get_player_by_join_hash(code_hash)
            if player is None:
                return "unknown_code", None, None
            comp = self.get_competition(player.competition_id)
            if comp is None:
                return "unknown_code", None, None
            # Running seats can bind additional lineup boxes after their first join.
            if player.status not in ("invited", "running"):
                return "already_joined", player, comp
            if player.join_code_expires_at is not None and player.join_code_expires_at < now:
                return "expired_code", player, comp
            if comp.status != "live":
                return "not_live", player, comp
            if any(deadline is not None and now >= deadline
                   for deadline in (player.ends_at, comp.scheduled_end_at)):
                return "run_over", player, comp
            # Lineup membership decides which slot this box feeds; a scenario
            # outside the lineup is a foreign box, not a re-join.
            lineup = self.get_competition_scenarios(comp.id) \
                or [(comp.scenario_name, comp.scenario_version)]
            if scenario_name not in [n for n, _v in lineup]:
                return "scenario_mismatch", player, comp
            entry_ver = next(v for n, v in lineup if n == scenario_name)
            if scenario_version != entry_ver:
                return "scenario_mismatch", player, comp
            slot = self.get_run_slot(player.player_id, scenario_name)
            if slot is not None:
                if slot.status == "reclaiming":
                    return "replacing_box", player, comp
                if slot.box_id or slot.box_released_at is not None:
                    return "already_joined", player, comp
            else:
                dup = self._conn.execute(
                    "SELECT 1 FROM boxes WHERE player_id = ? "
                    "AND scenario_name = ? LIMIT 1",
                    (player.player_id, scenario_name)).fetchone()
                if dup is not None:
                    return "already_joined", player, comp
            try:
                with self._savepoint():
                    self._conn.execute(
                        "INSERT INTO boxes (box_id, public_key, scenario_name, "
                        "scenario_version, enrolled_at, last_seq, last_boot_id, t0, "
                        "competition_id, player_id) VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?, ?)",
                        (box_id, public_key, scenario_name, scenario_version, now,
                         player.started_at if player.started_at is not None else now,
                         comp.id, player.player_id),
                    )
            except sqlite3.IntegrityError:
                return "duplicate_box", player, comp
            # The team clock starts at the FIRST box bind and governs every box of
            # the seat: a later bind does not move started_at/ends_at.
            duration = comp.duration_s if duration_s is None else duration_s
            first_bind = player.started_at is None
            clock_sql = ("started_at = ?, ends_at = MIN(COALESCE(ends_at, ?), ?), "
                         if first_bind else "")
            clock_vals = ((now, now + duration, now + duration)
                          if first_bind else ())
            self._conn.execute(
                f"UPDATE players SET status = 'running', {clock_sql}"
                "box_id = CASE WHEN ? THEN ? ELSE box_id END, box_released_at = NULL "
                "WHERE player_id = ?",
                (*clock_vals, scenario_name == comp.scenario_name, box_id, player.player_id),
            )
            if slot is None:
                slot_id = uuid.uuid4().hex
                self._conn.execute(
                    "INSERT INTO run_slots (slot_id, player_id, competition_id, "
                    "scenario_name, scenario_version, box_id, status, bound_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'running', ?)",
                    (slot_id, player.player_id, comp.id, scenario_name,
                     entry_ver, box_id, now),
                )
            else:
                self._conn.execute(
                    "UPDATE run_slots SET box_id = ?, status = 'running', "
                    "bound_at = COALESCE(bound_at, ?), claim_error = NULL "
                    "WHERE slot_id = ?", (box_id, now, slot.slot_id))
            # The one-time code clears only once every lineup scenario has a
            # bound box, so every box of the lineup can present it even if
            # run_slots rows were not pre-seeded.
            bound_scenarios = {
                r["scenario_name"]
                for r in self._conn.execute(
                    "SELECT scenario_name FROM run_slots "
                    "WHERE player_id = ? AND box_id IS NOT NULL "
                    "UNION SELECT scenario_name FROM boxes WHERE player_id = ?",
                    (player.player_id, player.player_id),
                ).fetchall()
            }
            if all(n in bound_scenarios for n, _v in lineup):
                self._conn.execute(
                    "UPDATE players SET join_code_hash = NULL, "
                    "join_code_plain = NULL, join_code_expires_at = NULL "
                    "WHERE player_id = ?", (player.player_id,))
            elif first_bind:
                # Keep the seat's join code alive for the run duration so a
                # multi-box team without a portal sweeper can still bind its
                # remaining boxes later in the run.
                run_end = now + duration
                self._conn.execute(
                    "UPDATE players SET join_code_expires_at = "
                    "MAX(COALESCE(join_code_expires_at, 0), ?) "
                    "WHERE player_id = ?", (run_end, player.player_id))
            self._conn.execute(
                "INSERT OR REPLACE INTO player_boxes (player_id, box_id, bound_at, "
                "unbound_at, reason) VALUES (?, ?, ?, NULL, 'join')",
                (player.player_id, box_id, now),
            )

            player = self.get_player(player.player_id)
            return "ok", player, comp

    def finish_player(self, player_id: str, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            self.update_player(player_id, status="finished", finished_at=now,
                               ends_at=now)
            self._conn.execute(
                "UPDATE run_slots SET status = 'finished' "
                "WHERE player_id = ? AND status = 'running'",
                (player_id,),
            )
            self._commit()

    def set_player_status(self, player_id: str, status: str,
                          expected: Optional[str] = None) -> bool:
        """Set a seat status, optionally only if it still has ``expected``.

        Admin actions use the expected value to make a stale disqualify and
        reinstate request resolve to one winner instead of both overwriting the
        other's decision.
        """
        return self.update_player(player_id, status=status, expected_status=expected)

    def release_player_box(self, player_id: str,
                           now: Optional[float] = None,
                           scenario_name: Optional[str] = None) -> None:
        """Record that this run's VM is gone; keeps the players row, box_id and
        scores so a late check-in is still accepted unscored."""
        now = time.time() if now is None else now
        player = self.get_player(player_id)
        if player is None:
            return
        comp = self.get_competition(player.competition_id)
        mirror_name = comp.scenario_name if comp else None
        with self._lock:
            if scenario_name is None:
                rows = self._conn.execute(
                    "SELECT slot_id, box_id, scenario_name FROM run_slots "
                    "WHERE player_id = ? AND box_released_at IS NULL "
                    "AND (box_id IS NOT NULL OR claim_uid IS NOT NULL "
                    "     OR claim_url IS NOT NULL OR claim_ticket IS NOT NULL)",
                    (player_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT slot_id, box_id, scenario_name FROM run_slots "
                    "WHERE player_id = ? AND scenario_name = ? "
                    "AND box_released_at IS NULL "
                    "AND (box_id IS NOT NULL OR claim_uid IS NOT NULL "
                    "     OR claim_url IS NOT NULL OR claim_ticket IS NOT NULL)",
                    (player_id, scenario_name),
                ).fetchall()
            if not rows and scenario_name is None:
                self.update_player(
                    player_id, claim_url=None, claim_uid=None,
                    claim_ticket=None, claim_expires_at=None,
                    box_released_at=now)
                self._conn.execute(
                    "UPDATE player_boxes SET unbound_at = ?, "
                    "reason = 'released' "
                    "WHERE player_id = ? AND unbound_at IS NULL",
                    (now, player_id))
                self._commit()
                return
            for r in rows:
                self._conn.execute(
                    "UPDATE run_slots SET box_released_at = ?, claim_url = NULL, "
                    "claim_uid = NULL, claim_ticket = NULL, "
                    "claim_expires_at = NULL, status = CASE WHEN status = 'releasing' "
                    "THEN 'finished' ELSE status END WHERE slot_id = ?",
                    (now, r["slot_id"]))
                if r["scenario_name"] == mirror_name:
                    self._conn.execute(
                        "UPDATE players SET claim_url = NULL, claim_uid = NULL, "
                        "claim_ticket = NULL, claim_expires_at = NULL "
                        "WHERE player_id = ?",
                        (player_id,))
                if r["box_id"]:
                    self._conn.execute(
                        "UPDATE player_boxes SET unbound_at = ?, "
                        "reason = 'released' "
                        "WHERE player_id = ? AND box_id = ? "
                        "AND unbound_at IS NULL",
                        (now, player_id, r["box_id"]))
            # Keep players.box_released_at in sync with whether ALL bound boxes
            # are released (or scenario_name is None, releasing the whole seat).
            unreleased_bound = self._conn.execute(
                "SELECT 1 FROM run_slots WHERE player_id = ? "
                "AND box_id IS NOT NULL AND box_released_at IS NULL LIMIT 1",
                (player_id,),
            ).fetchone()
            if scenario_name is None or (rows and unreleased_bound is None):
                self._conn.execute(
                    "UPDATE players SET box_released_at = COALESCE(box_released_at, ?) "
                    "WHERE player_id = ?",
                    (now, player_id),
                )
            if scenario_name is None:
                self._conn.execute(
                    "UPDATE players SET claim_url = NULL, claim_uid = NULL, "
                    "claim_ticket = NULL, claim_expires_at = NULL "
                    "WHERE player_id = ?",
                    (player_id,),
                )
            self._commit()

    def remove_player(self, player_id: str) -> None:
        player = self.get_player(player_id)
        if player is None:
            return
        now = time.time()
        with self._lock:
            self._conn.execute(
                "UPDATE player_boxes SET unbound_at = ?, reason = 'removed' "
                "WHERE player_id = ? AND unbound_at IS NULL",
                (now, player_id),
            )
            slots = self.list_run_slots(player_id)
            for item in [player, *slots]:
                if item.claim_uid:
                    self.queue_workshop_release(player.competition_id, item.claim_uid)
                if item.claim_ticket:
                    self.queue_workshop_ticket(player.competition_id, item.claim_ticket)
            self._conn.execute(
                "UPDATE run_slots SET status = 'removed', claim_url = NULL, "
                "claim_uid = NULL, claim_ticket = NULL, claim_expires_at = NULL, "
                "claim_error = NULL WHERE player_id = ?",
                (player_id,),
            )
            self._conn.execute(
                "DELETE FROM team_members WHERE player_id = ?", (player_id,))
            self._conn.execute(
                "DELETE FROM player_sessions WHERE player_id = ?", (player_id,))
            self._conn.execute(
                "UPDATE players SET status = 'removed', join_code_hash = NULL, "
                "join_code_plain = NULL, join_code_expires_at = NULL, "
                "team_token_hash = NULL, team_token_plain = NULL, "
                "claim_url = NULL, claim_uid = NULL, claim_ticket = NULL, claim_expires_at = NULL, "
                "claim_error = NULL, display_name_norm = CASE "
                "WHEN instr(display_name_norm, char(31)) = 0 "
                "THEN display_name_norm || char(31) || player_id "
                "ELSE display_name_norm END "
                "WHERE player_id = ?", (player_id,),
            )
            self._commit()


