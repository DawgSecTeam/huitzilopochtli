"""SQLite-backed storage. See architecture.md §11.2."""
import contextlib
import json
import os
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

from common.schema import SLA_HISTORY_MAX
from engine.store_schema import (
    schema_deferred_statements,
    schema_table_names,
    schema_table_statements,
)

def _load_sla_history(raw) -> list:
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    out = [str(item).upper() for item in data if str(item).upper() in ("UP", "DOWN")]
    return out[-SLA_HISTORY_MAX:]


def _dump_sla_history(history) -> str:
    values = [str(item).upper() for item in (history or [])
              if str(item).upper() in ("UP", "DOWN")]
    return json.dumps(values[-SLA_HISTORY_MAX:])



from engine.store_boxes import BoxesMixin, _dump_sla_history, _load_sla_history  # noqa: F401
from engine.store_competitions import CompetitionsMixin
from engine.store_migrations import MigrationsMixin
from engine.store_players import PlayersMixin
from engine.store_records import (  # noqa: F401
    AdminSessionRecord,
    AuditRecord,
    BoxRecord,
    CompetitionRecord,
    JoinCodeCollision,
    PlayerRecord,
    normalize_name,
    RunSlotRecord,
    ScoreRow,
    SlaStateRecord,
)


class Store(MigrationsMixin, BoxesMixin, CompetitionsMixin, PlayersMixin):
    def __init__(self, db_path: str):
        """Open the sqlite3 file at db_path and ensure the schema exists. SQLite
        creates new files world-readable; create/tighten to 0600 -- the DB holds the
        engine-only rubric and the adversary server secret."""
        # Reentrant so Store methods can run inside atomic() on the same thread.
        self._lock = threading.RLock()
        self._txn_depth = 0
        database_existed = False
        if db_path != ":memory:":
            database_existed = os.path.exists(db_path)
            directory = os.path.dirname(os.path.abspath(db_path))
            if directory and not os.path.isdir(directory):
                os.makedirs(directory, mode=0o700, exist_ok=True)
            fd = os.open(db_path, os.O_RDWR | os.O_CREAT, 0o600)
            os.close(fd)
            try:
                os.chmod(db_path, 0o600)
            except OSError:
                pass
        self._conn = sqlite3.connect(db_path, timeout=5.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn_closed = False
        self._sp_counter = 0
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")

            # Capture file existence before os.open(..., O_CREAT): an existing
            # empty SQLite file is still an existing database and must produce
            # a warning when its expected tables are absent.  Inspect the
            # database itself as well, since SQLite internal tables do not count
            # as application schema.
            existing_tables = {
                row["name"] for row in self._conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            expected_tables = set(schema_table_names())
            missing_tables = sorted(expected_tables - existing_tables)
            if database_existed and missing_tables:
                print(
                    "WARNING: existing database is missing expected table(s): "
                    + ", ".join(missing_tables),
                    file=sys.stderr,
                    flush=True,
                )

            # Create tables first.  Migrations add reference columns before any
            # deferred index is executed, so old schemas cannot crash on an
            # index such as idx_boxes_competition.
            for statement in schema_table_statements():
                self._conn.execute(statement)
            self._migrate_schema()
            for statement in schema_deferred_statements():
                self._conn.execute(statement)
            self._conn.commit()


    def close(self) -> None:
        """Close the connection on the way out of the process.

        Only the engine's drain calls this. It checkpoints the WAL, so the next
        start does not replay it — the point of closing being that a reload
        spends as little time as possible with the port not yet serving.
        Idempotent; a daemon thread still running behind the drain gets a plain
        "closed database" error, which the sweep's own error handling already
        absorbs."""
        with self._lock:
            if self._conn_closed:
                return
            self._conn_closed = True
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def _commit(self) -> None:
        """Commit unless an enclosing atomic() block owns the transaction."""
        if self._txn_depth == 0:
            self._conn.commit()

    @contextlib.contextmanager
    def _savepoint(self):
        """Isolate an IntegrityError-catching write so a nested failure inside
        ``with store.atomic():`` rolls back only the inner statement."""
        if self._txn_depth > 0:
            self._sp_counter += 1
            sp = f"sp_{self._sp_counter}"
            self._conn.execute(f"SAVEPOINT {sp}")
            try:
                yield
                self._conn.execute(f"RELEASE SAVEPOINT {sp}")
            except BaseException:
                self._conn.execute(f"ROLLBACK TO SAVEPOINT {sp}")
                self._conn.execute(f"RELEASE SAVEPOINT {sp}")
                raise
        else:
            try:
                yield
            except BaseException:
                self._conn.rollback()
                raise

    @contextlib.contextmanager
    def atomic(self):
        """Run several Store calls as one transaction; holds the store lock so other
        threads' Store calls wait."""
        with self._lock:
            if self._txn_depth == 0 and not self._conn.in_transaction:
                self._conn.execute("BEGIN IMMEDIATE")
            self._txn_depth += 1
            try:
                yield
                if self._txn_depth == 1:
                    self._conn.commit()
            except BaseException:
                if self._txn_depth == 1:
                    self._conn.rollback()
                raise
            finally:
                self._txn_depth -= 1



    def create_admin_session(self, session_hash: str, username: str,
                             csrf_token: str, expires_at: float) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO admin_sessions (session_hash, username, csrf_token, "
                "created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (session_hash, username, csrf_token, now, expires_at),
            )
            self._commit()

    def get_admin_session(self, session_hash: str) -> Optional[AdminSessionRecord]:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM admin_sessions WHERE session_hash = ? AND expires_at > ?",
                (session_hash, now),
            ).fetchone()
        if row is None:
            return None
        return AdminSessionRecord(
            session_hash=row["session_hash"], username=row["username"],
            csrf_token=row["csrf_token"], created_at=row["created_at"],
            expires_at=row["expires_at"],
        )

    def delete_admin_session(self, session_hash: str) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM admin_sessions WHERE session_hash = ?", (session_hash,)
            )
            self._commit()

    def purge_admin_sessions(self) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM admin_sessions WHERE expires_at <= ?", (time.time(),)
            )
            self._commit()

    def add_audit(self, actor: str, action: str,
                  competition_id: Optional[str] = None,
                  player_id: Optional[str] = None,
                  details_json: Optional[str] = None,
                  remote_addr: Optional[str] = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_log (ts, actor, action, competition_id, player_id, "
                "details_json, remote_addr) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (time.time(), actor, action, competition_id, player_id,
                 details_json, remote_addr),
            )
            self._commit()

    def list_audit(self, limit: int = 200,
                   competition_id: Optional[str] = None) -> list:
        with self._lock:
            if competition_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_log WHERE competition_id = ? "
                    "ORDER BY id DESC LIMIT ?", (competition_id, limit)
                ).fetchall()
        return [AuditRecord(
            id=r["id"], ts=r["ts"], actor=r["actor"], action=r["action"],
            competition_id=r["competition_id"], player_id=r["player_id"],
            details_json=r["details_json"], remote_addr=r["remote_addr"],
        ) for r in rows]

    def get_admin_operation(self, operation_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM admin_operations WHERE id = ?", (operation_id,)
            ).fetchone()
            return dict(row) if row else None

    def find_admin_operation(self, kind: str, request_key: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM admin_operations WHERE kind = ? AND request_key = ?",
                (kind, request_key),
            ).fetchone()
            return dict(row) if row else None

    def create_admin_operation(self, kind: str, request_key: str, request_json: str,
                               competition_id: str, step: str) -> dict:
        operation_id = uuid.uuid4().hex
        with self._lock:
            self._conn.execute(
                "INSERT INTO admin_operations "
                "(id, kind, request_key, request_json, competition_id, status, step) "
                "VALUES (?, ?, ?, ?, ?, 'pending', ?)",
                (operation_id, kind, request_key, request_json, competition_id, step),
            )
            self._commit()
            return self.get_admin_operation(operation_id)

    def update_admin_operation(self, operation_id: str, status: str, step: str,
                               error: Optional[str] = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE admin_operations SET status = ?, step = ?, error = ? WHERE id = ?",
                (status, step, error, operation_id),
            )
            self._commit()

    def interrupt_admin_deployments(self) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE admin_operations SET status = 'failed', error = ? "
                "WHERE kind = 'deploy' AND status = 'pending'",
                ("Engine restarted. Inspect the draft and existing pool before continuing.",),
            )
            self._commit()

    def get_meta(self, key: str) -> Optional[str]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT value FROM engine_meta WHERE key = ?", (key,)
            )
            row = cur.fetchone()
        return row["value"] if row is not None else None

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO engine_meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self._commit()
