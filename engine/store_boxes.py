"""Boxes, tokens, check-ins, scores, SLA, adversary, and scenarios repository mixin."""
import json
import os
import sqlite3
import time
from typing import Optional

from common.schema import SLA_HISTORY_MAX
from engine.store_records import BoxRecord, ScoreRow, SlaStateRecord

#: Default number of check-in receipts kept per box before the oldest are
#: trimmed (#136/#101). The checkins table is an append-only receipt log the
#: engine never reads back, so a bound keeps a chatty box from growing the
#: database without limit. Overridable per process with
#: HUITZILOPOCHTLI_CHECKIN_RETENTION.
DEFAULT_CHECKIN_RETENTION = 500


def _checkin_retention() -> int:
    """The per-box check-in retention bound; falls back to the default on a
    malformed HUITZILOPOCHTLI_CHECKIN_RETENTION and never goes below 1."""
    try:
        return max(1, int(os.environ.get(
            "HUITZILOPOCHTLI_CHECKIN_RETENTION", str(DEFAULT_CHECKIN_RETENTION))))
    except ValueError:
        return DEFAULT_CHECKIN_RETENTION


def _load_sla_history(raw) -> list:
    if not raw:
        return []
    try:
        items = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(items, list):
        return []
    return [str(item).upper() for item in items
            if str(item).upper() in ("UP", "DOWN")][-SLA_HISTORY_MAX:]


def _dump_sla_history(history) -> str:
    values = [str(item).upper() for item in (history or [])
              if str(item).upper() in ("UP", "DOWN")]
    return json.dumps(values[-SLA_HISTORY_MAX:])


class BoxesMixin:
    """Token, box, check-in, score, SLA, adversary log, and scenario queries."""

    def get_token(self, token: str) -> Optional[dict]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT scenario_name, expires_at, consumed_at FROM enrollment_tokens "
                "WHERE token = ?",
                (token,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return {
            "scenario_name": row["scenario_name"],
            "expires_at": row["expires_at"],
            "consumed_at": row["consumed_at"],
        }

    def consume_token(self, token: str) -> None:
        import time

        with self._lock:
            self._conn.execute(
                "UPDATE enrollment_tokens SET consumed_at = ? WHERE token = ?",
                (time.time(), token),
            )
            self._commit()

    def create_box(self, box_id: str, public_key: str, scenario_name: str,
                    scenario_version: int = 0, competition_id: Optional[str] = None,
                    player_id: Optional[str] = None,
                    t0: Optional[float] = None) -> None:
        import time

        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO boxes (box_id, public_key, scenario_name, scenario_version, "
                "enrolled_at, last_seq, last_boot_id, t0, competition_id, player_id) "
                "VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?, ?)",
                (box_id, public_key, scenario_name, scenario_version, now, t0,
                 competition_id, player_id),
            )
            self._commit()

    def enroll_box_atomic(self, token: str, box_id: str, public_key: str,
                            scenario_name: str, scenario_version: int = 0) -> str:
        """Atomically validate and consume token and create box; returns one of
        ok | unknown_token | already_consumed | expired | scenario_mismatch |
        duplicate_box."""
        import time

        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT scenario_name, expires_at, consumed_at "
                "FROM enrollment_tokens WHERE token = ?",
                (token,),
            ).fetchone()
            if row is None:
                return "unknown_token"
            if row["consumed_at"] is not None:
                return "already_consumed"
            if row["expires_at"] < now:
                return "expired"
            if row["scenario_name"] != scenario_name:
                return "scenario_mismatch"
            try:
                with self._savepoint():
                    self._conn.execute(
                        "INSERT INTO boxes (box_id, public_key, scenario_name, "
                        "scenario_version, enrolled_at, last_seq, last_boot_id, t0) "
                        "VALUES (?, ?, ?, ?, ?, 0, NULL, NULL)",
                        (box_id, public_key, row["scenario_name"], scenario_version, now),
                    )
            except sqlite3.IntegrityError:
                return "duplicate_box"
            self._conn.execute(
                "UPDATE enrollment_tokens SET consumed_at = ? WHERE token = ?",
                (now, token),
            )
            self._commit()
            return "ok"

    def create_token(self, token: str, scenario_name: str, expires_at: float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO enrollment_tokens (token, scenario_name, expires_at, "
                "consumed_at) VALUES (?, ?, ?, NULL)",
                (token, scenario_name, expires_at),
            )
            self._commit()


    def get_box(self, box_id: str) -> Optional[BoxRecord]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT box_id, public_key, scenario_name, scenario_version, enrolled_at, "
                "last_seq, last_boot_id, t0, competition_id, player_id "
                "FROM boxes WHERE box_id = ?",
                (box_id,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return BoxRecord(
            box_id=row["box_id"],
            public_key=row["public_key"],
            scenario_name=row["scenario_name"],
            scenario_version=row["scenario_version"],
            enrolled_at=row["enrolled_at"],
            last_seq=row["last_seq"],
            last_boot_id=row["last_boot_id"],
            t0=row["t0"],
            competition_id=row["competition_id"],
            player_id=row["player_id"],
        )

    def set_t0_if_unset(self, box_id: str, t0: float) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE boxes SET t0 = ? WHERE box_id = ? AND t0 IS NULL",
                (t0, box_id),
            )
            self._commit()

    def get_or_set_t0(self, box_id: str, now: float) -> float:
        """Atomically set T0 if unset and return the authoritative value; the read
        stays inside the transaction so concurrent first check-ins share one receipt
        time."""
        with self._lock:
            self._conn.execute(
                "UPDATE boxes SET t0 = ? WHERE box_id = ? AND t0 IS NULL",
                (now, box_id),
            )
            row = self._conn.execute(
                "SELECT t0 FROM boxes WHERE box_id = ?", (box_id,)
            ).fetchone()
            self._commit()
            return float(row["t0"]) if row is not None and row["t0"] is not None else now

    def update_box_seq(self, box_id: str, seq: int, boot_id: str) -> bool:
        """Advance last_seq only if seq is strictly greater (atomic via guard)."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE boxes SET last_seq = ?, last_boot_id = ? "
                "WHERE box_id = ? AND last_seq < ?",
                (seq, boot_id, box_id, seq),
            )
            self._commit()
            return cur.rowcount == 1

    def save_checkin(self, box_id: str, seq: int, received_at: float,
                      bundle_json: str, sig: Optional[bytes] = None) -> None:
        """Persist a check-in, optionally including its verification signature.

        The optional argument keeps the original four-argument storage API
        compatible with existing callers and fixtures.
        """
        with self._lock:
            self._conn.execute(
                "INSERT INTO checkins (box_id, seq, received_at, bundle_json, sig) "
                "VALUES (?, ?, ?, ?, ?)",
                (box_id, seq, received_at, bundle_json, sig),
            )
            # Retention bound (#136/#101): keep only the most recent N receipts
            # for this box. seq is the box's strictly increasing counter, so
            # "most recent" is the highest seqs. The table is never read back
            # by the engine, so trimming old rows is safe.
            self._conn.execute(
                "DELETE FROM checkins WHERE box_id = ? AND seq NOT IN ("
                "SELECT seq FROM checkins WHERE box_id = ? "
                "ORDER BY seq DESC LIMIT ?)",
                (box_id, box_id, _checkin_retention()),
            )
            self._commit()

    def upsert_score(self, box_id: str, scenario_name: str, total: int,
                     hardening_points: Optional[int] = None,
                     service_points: int = 0,
                     forensics_points: int = 0,
                     score_json: Optional[str] = None,
                     ungraded_count: int = 0,
                     updated_at: Optional[float] = None) -> None:
        now = time.time() if updated_at is None else updated_at
        hardening = total if hardening_points is None else hardening_points
        ungraded = ungraded_count if isinstance(ungraded_count, int) else 0
        with self._lock:
            self._conn.execute(
                "INSERT INTO scores (box_id, scenario_name, total, updated_at, "
                "first_scored_at, hardening_points, service_points, score_json, "
                "ungraded_count, forensics_points) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(box_id) DO UPDATE SET "
                "scenario_name = excluded.scenario_name, "
                "total = excluded.total, "
                "updated_at = excluded.updated_at, "
                "hardening_points = excluded.hardening_points, "
                "service_points = excluded.service_points, "
                "forensics_points = excluded.forensics_points, "
                "score_json = excluded.score_json, "
                "ungraded_count = excluded.ungraded_count",
                (box_id, scenario_name, total, now, now, hardening,
                 service_points, score_json, ungraded, forensics_points),
            )
            self._commit()

    def get_score(self, box_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT box_id, scenario_name, total, updated_at, first_scored_at, "
                "hardening_points, service_points, forensics_points, score_json, "
                "ungraded_count "
                "FROM scores WHERE box_id = ?", (box_id,)
            ).fetchone()
        if row is None:
            return None
        return {
            "box_id": row["box_id"], "scenario_name": row["scenario_name"],
            "total": row["total"], "updated_at": row["updated_at"],
            "first_scored_at": row["first_scored_at"],
            "hardening_points": row["hardening_points"],
            "service_points": row["service_points"],
            "forensics_points": row["forensics_points"],
            "score_json": row["score_json"],
            "ungraded_count": row["ungraded_count"],
        }

    def get_scores_for_boxes(self, box_ids) -> dict:
        ids = list(dict.fromkeys(b for b in box_ids if b))
        if not ids:
            return {}
        out = {}
        with self._lock:
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                placeholders = ",".join("?" * len(chunk))
                rows = self._conn.execute(
                    "SELECT box_id, scenario_name, total, updated_at, first_scored_at, "
                    "hardening_points, service_points, forensics_points, score_json, "
                    "ungraded_count "
                    f"FROM scores WHERE box_id IN ({placeholders})",
                    chunk,
                ).fetchall()
                for row in rows:
                    out[row["box_id"]] = {
                        "box_id": row["box_id"], "scenario_name": row["scenario_name"],
                        "total": row["total"], "updated_at": row["updated_at"],
                        "first_scored_at": row["first_scored_at"],
                        "hardening_points": row["hardening_points"],
                        "service_points": row["service_points"],
                        "forensics_points": row["forensics_points"],
                        "score_json": row["score_json"],
                        "ungraded_count": row["ungraded_count"],
                    }
        return out

    def get_sla_states_for_boxes(self, box_ids) -> dict:
        ids = list(dict.fromkeys(b for b in box_ids if b))
        if not ids:
            return {}
        out: dict = {}
        with self._lock:
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                placeholders = ",".join("?" * len(chunk))
                rows = self._conn.execute(
                    "SELECT box_id, check_id, state, consec_ok, consec_fail, "
                    "last_credited_at, accrued_points, last_observed_at, "
                    "last_changed_at, history_json "
                    f"FROM sla_state WHERE box_id IN ({placeholders})",
                    chunk,
                ).fetchall()
                for row in rows:
                    rec = SlaStateRecord(
                        box_id=row["box_id"], check_id=row["check_id"],
                        state=row["state"], consec_ok=row["consec_ok"],
                        consec_fail=row["consec_fail"],
                        last_credited_at=row["last_credited_at"],
                        accrued_points=row["accrued_points"],
                        last_observed_at=row["last_observed_at"],
                        last_changed_at=row["last_changed_at"],
                        history=_load_sla_history(row["history_json"]),
                    )
                    out.setdefault(row["box_id"], {})[row["check_id"]] = rec
        return out


    def shift_sla_credit_clocks(self, box_ids, seconds: float) -> int:
        """Move every SLA credit clock forward by ``seconds`` (competition
        pause resume). No history/observation change: the paused interval is
        neither credited nor penalized."""
        ids = list(dict.fromkeys(b for b in box_ids if b))
        if not ids or not seconds:
            return 0
        with self.atomic():
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                placeholders = ",".join("?" * len(chunk))
                self._conn.execute(
                    "UPDATE sla_state SET last_credited_at = last_credited_at + ? "
                    f"WHERE box_id IN ({placeholders})",
                    (float(seconds), *chunk),
                )
        return len(ids)

    def get_sla_state(self, box_id: str, check_id: str) -> Optional[SlaStateRecord]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT box_id, check_id, state, consec_ok, consec_fail, "
                "last_credited_at, accrued_points, last_observed_at, "
                "last_changed_at, history_json "
                "FROM sla_state WHERE box_id = ? AND check_id = ?",
                (box_id, check_id),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return SlaStateRecord(
            box_id=row["box_id"], check_id=row["check_id"], state=row["state"],
            consec_ok=row["consec_ok"], consec_fail=row["consec_fail"],
            last_credited_at=row["last_credited_at"],
            accrued_points=row["accrued_points"],
            last_observed_at=row["last_observed_at"],
            last_changed_at=row["last_changed_at"],
            history=_load_sla_history(row["history_json"]),
        )

    def save_sla_state(self, rec: SlaStateRecord) -> None:
        rec.history = _load_sla_history(_dump_sla_history(rec.history))
        with self._lock:
            self._conn.execute(
                "INSERT INTO sla_state (box_id, check_id, state, consec_ok, "
                "consec_fail, last_credited_at, accrued_points, last_observed_at, "
                "last_changed_at, history_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(box_id, check_id) DO UPDATE SET "
                "state = excluded.state, consec_ok = excluded.consec_ok, "
                "consec_fail = excluded.consec_fail, "
                "last_credited_at = excluded.last_credited_at, "
                "accrued_points = excluded.accrued_points, "
                "last_observed_at = excluded.last_observed_at, "
                "last_changed_at = excluded.last_changed_at, "
                "history_json = excluded.history_json",
                (rec.box_id, rec.check_id, rec.state, rec.consec_ok,
                 rec.consec_fail, rec.last_credited_at, rec.accrued_points,
                 rec.last_observed_at, rec.last_changed_at,
                 _dump_sla_history(rec.history)),
            )
            self._commit()

    def update_sla_atomic(self, box_id: str, check_id: str, apply_fn,
                           observed_at: Optional[float] = None) -> "SlaStateRecord":
        """Atomically read-modify-write an SLA state row via ``apply_fn``."""
        observed = time.time() if observed_at is None else observed_at
        with self._lock:
            cur = self._conn.execute(
                "SELECT box_id, check_id, state, consec_ok, consec_fail, "
                "last_credited_at, accrued_points, last_observed_at, "
                "last_changed_at, history_json "
                "FROM sla_state WHERE box_id = ? AND check_id = ?",
                (box_id, check_id),
            )
            row = cur.fetchone()
            old_state = None if row is None else row["state"]
            rec = None if row is None else SlaStateRecord(
                box_id=row["box_id"], check_id=row["check_id"], state=row["state"],
                consec_ok=row["consec_ok"], consec_fail=row["consec_fail"],
                last_credited_at=row["last_credited_at"],
                accrued_points=row["accrued_points"],
                last_observed_at=row["last_observed_at"],
                last_changed_at=row["last_changed_at"],
                history=_load_sla_history(row["history_json"]),
            )
            new_rec = apply_fn(rec)
            new_rec.last_observed_at = observed
            if old_state is None or old_state != new_rec.state:
                new_rec.last_changed_at = observed
            elif not new_rec.last_changed_at:
                new_rec.last_changed_at = observed
            history = list(new_rec.history or [])
            history.append(new_rec.state)
            new_rec.history = history[-SLA_HISTORY_MAX:]
            self._conn.execute(
                "INSERT INTO sla_state (box_id, check_id, state, consec_ok, "
                "consec_fail, last_credited_at, accrued_points, last_observed_at, "
                "last_changed_at, history_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(box_id, check_id) DO UPDATE SET "
                "state = excluded.state, consec_ok = excluded.consec_ok, "
                "consec_fail = excluded.consec_fail, "
                "last_credited_at = excluded.last_credited_at, "
                "accrued_points = excluded.accrued_points, "
                "last_observed_at = excluded.last_observed_at, "
                "last_changed_at = excluded.last_changed_at, "
                "history_json = excluded.history_json",
                (new_rec.box_id, new_rec.check_id, new_rec.state, new_rec.consec_ok,
                 new_rec.consec_fail, new_rec.last_credited_at,
                 new_rec.accrued_points, new_rec.last_observed_at,
                 new_rec.last_changed_at, _dump_sla_history(new_rec.history)),
            )
            self._commit()
            return new_rec

    def get_issued_event_ids(self, box_id: str) -> set:
        with self._lock:
            cur = self._conn.execute(
                "SELECT event_id FROM adversary_log WHERE box_id = ?", (box_id,)
            )
            return {row["event_id"] for row in cur.fetchall()}

    def get_issued_directives(self, box_id: str) -> list:
        with self._lock:
            cur = self._conn.execute(
                "SELECT event_id, action, params_json, fire_time, affects_check "
                "FROM adversary_log WHERE box_id = ? ORDER BY issued_at, rowid",
                (box_id,),
            )
            rows = cur.fetchall()
        return [
            {"event_id": r["event_id"], "action": r["action"],
             "params": json.loads(r["params_json"]),
             "fire_time": r["fire_time"], "affects_check": r["affects_check"]}
            for r in rows
        ]

    def log_adversary_event(self, box_id: str, event_id: str, action: str,
                             issued_at: float, params: dict,
                             fire_time: Optional[float] = None,
                             affects_check: Optional[str] = None) -> bool:
        """Record directive fire; True if this call won the race."""
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO adversary_log (box_id, event_id, action, "
                "issued_at, params_json, fire_time, affects_check) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (box_id, event_id, action, issued_at, json.dumps(params),
                 fire_time, affects_check),
            )
            self._commit()
            return cur.rowcount == 1

    def get_active_adversary_effects(self, box_id: str,
                                     received_at: float) -> list:
        with self._lock:
            cur = self._conn.execute(
                "SELECT event_id, action, params_json, fire_time, affects_check, "
                "issued_at FROM adversary_log "
                "WHERE box_id = ? AND affects_check IS NOT NULL "
                "AND restored_at IS NULL AND fire_time IS NOT NULL "
                "AND fire_time <= ? ORDER BY issued_at, rowid",
                (box_id, received_at),
            )
            rows = cur.fetchall()
        return [
            {"event_id": r["event_id"], "action": r["action"],
             "params": json.loads(r["params_json"]),
             "fire_time": r["fire_time"], "affects_check": r["affects_check"],
             "issued_at": r["issued_at"]}
            for r in rows
        ]

    def mark_adversary_restored(self, box_id: str, event_id: str,
                                restored_at: float) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE adversary_log SET restored_at = ? "
                "WHERE box_id = ? AND event_id = ? AND restored_at IS NULL",
                (restored_at, box_id, event_id),
            )
            self._commit()


    def get_scores(self, scenario_name: str) -> list:
        """Return scores ranked by total, then immutable first-scored time. Tie-break
        by first-scored, never last check-in: a player must not freeze a winning tie
        by stopping check-ins."""
        with self._lock:
            cur = self._conn.execute(
                "SELECT box_id, scenario_name, total, updated_at, first_scored_at "
                "FROM scores WHERE scenario_name = ? "
                "ORDER BY total DESC, first_scored_at ASC, box_id ASC",
                (scenario_name,),
            )
            rows = cur.fetchall()
        return [
            ScoreRow(
                box_id=row["box_id"],
                scenario_name=row["scenario_name"],
                total=row["total"],
                updated_at=row["updated_at"],
                first_scored_at=row["first_scored_at"],
            )
            for row in rows
        ]


    def save_scenario(self, scenario_name: str, scenario_version: int,
                       rubric_json: str, adversary_json: str,
                       services_json: str = "[]",
                       pool_json: Optional[str] = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO scenarios (scenario_name, scenario_version, rubric_json, "
                "adversary_json, uploaded_at, services_json, pool_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(scenario_name, scenario_version) DO UPDATE SET "
                "rubric_json = excluded.rubric_json, "
                "adversary_json = excluded.adversary_json, "
                "uploaded_at = excluded.uploaded_at, "
                "services_json = excluded.services_json, "
                "pool_json = excluded.pool_json",
                (scenario_name, scenario_version, rubric_json, adversary_json,
                 time.time(), services_json, pool_json),
            )
            self._commit()

    def get_scenario(self, scenario_name: str,
                     scenario_version: int) -> Optional[dict]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT rubric_json, adversary_json, uploaded_at, services_json, "
                "pool_json FROM scenarios WHERE scenario_name = ? AND scenario_version = ?",
                (scenario_name, scenario_version),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return {
            "rubric_json": row["rubric_json"],
            "adversary_json": row["adversary_json"],
            "uploaded_at": row["uploaded_at"],
            "services_json": row["services_json"],
            "pool_json": row["pool_json"],
        }

    def list_scenarios(self) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT scenario_name, scenario_version, uploaded_at FROM scenarios "
                "ORDER BY uploaded_at DESC"
            ).fetchall()
        return [(r["scenario_name"], r["scenario_version"], r["uploaded_at"])
                for r in rows]

    def get_latest_scenario_version(self, scenario_name: str) -> Optional[int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT MAX(scenario_version) AS version FROM scenarios "
                "WHERE scenario_name = ?",
                (scenario_name,),
            ).fetchone()
        return row["version"] if row is not None else None

    def versions_in_use(self) -> set:
        """(scenario_name, version) pairs a live competition is serving across
        its entire lineup; a version bump must not strand a run already under way."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT scenario_name, scenario_version FROM competitions "
                "WHERE status = 'live' "
                "UNION "
                "SELECT DISTINCT cs.scenario_name, cs.scenario_version "
                "FROM competition_scenarios cs "
                "JOIN competitions c ON c.id = cs.competition_id "
                "WHERE c.status = 'live'"
            ).fetchall()
        return {(r["scenario_name"], r["scenario_version"]) for r in rows}

    def delete_scenario_versions(self, scenario_name: str,
                                 keep_version: int,
                                 keep_versions: Optional[set] = None) -> None:
        """Purge every stored version of a scenario except the kept ones (the
        folder's current plus versions a live competition still serves)."""
        keep = {keep_version} | set(keep_versions or ())
        placeholders = ",".join("?" * len(keep))
        with self._lock:
            self._conn.execute(
                f"DELETE FROM scenarios WHERE scenario_name = ? "
                f"AND scenario_version NOT IN ({placeholders})",
                (scenario_name, *sorted(keep)),
            )
            self._commit()

    def delete_scenario(self, scenario_name: str) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM scenarios WHERE scenario_name = ?",
                (scenario_name,),
            )
            self._commit()
