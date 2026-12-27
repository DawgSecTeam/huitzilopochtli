"""SQLite-backed storage. See architecture.md §11.2."""
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import uuid
from typing import Optional

from engine import audit_chain
from engine.store_schema import (
    schema_deferred_statements,
    schema_table_columns,
    schema_table_names,
    schema_table_statements,
)
from engine.store_boxes import BoxesMixin
from engine.store_competitions import CompetitionsMixin
from engine.store_players import PlayersMixin
from engine.store_records import (  # noqa: F401
    AdminSessionRecord,
    AuditRecord,
    BoxRecord,
    CompetitionRecord,
    JoinCodeCollision,
    PlayerRecord,
    RunSlotRecord,
    ScoreRow,
    SlaStateRecord,
    normalize_name,
)


class Store(BoxesMixin, CompetitionsMixin, PlayersMixin):
    def __init__(self, db_path: str):
        """Open the sqlite3 file at db_path and ensure the schema exists. SQLite
        creates new files world-readable; create/tighten to 0600 -- the DB holds the
        engine-only rubric and the adversary server secret."""
        # Reentrant so Store methods can run inside atomic() on the same thread.
        self._lock = threading.RLock()
        self._txn_depth = 0
        self._txn_owner_tid: Optional[int] = None
        self._db_path = db_path
        # Lock order: _reader_lock before _lock. One shared reader connection
        # keeps short-lived HTTP and sweeper threads from accumulating fds.
        self._reader_lock = threading.Lock()
        self._reader_conn = None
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
        self._audit_key_cache: Optional[bytes] = None
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
                self._conn.execute("PRAGMA temp_store=MEMORY")
                self._conn.execute("PRAGMA cache_size=-16000")

            existing_tables = {
                row["name"] for row in self._conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            if existing_tables:
                try:
                    self._reject_legacy_schema(existing_tables)
                except RuntimeError:
                    self._conn.close()
                    self._conn_closed = True
                    raise

            for statement in schema_table_statements():
                self._conn.execute(statement)
            # Resolve the audit chain key eagerly (H-07): it must be stable
            # across restarts, so it is generated and persisted on first use
            # rather than derived lazily per call. Runs inside this init
            # transaction; the commit below persists it.
            self._audit_chain_key()
            for statement in schema_deferred_statements():
                self._conn.execute(statement)
            self._conn.commit()

    def _table_columns(self, table: str) -> dict:
        rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {row["name"]: row for row in rows}

    def _reject_legacy_schema(self, existing_tables: set) -> None:
        """Refuse to open databases with an older schema; no in-place migration."""
        problems = []
        expected_tables = set(schema_table_names())
        missing_tables = sorted(expected_tables - existing_tables)
        if missing_tables:
            problems.append("missing table(s): " + ", ".join(missing_tables))

        for table, expected_cols in schema_table_columns().items():
            if table not in existing_tables:
                continue
            actual_cols = self._table_columns(table)
            missing_cols = sorted(set(expected_cols) - set(actual_cols))
            if missing_cols:
                problems.append(
                    f"table {table} missing column(s): " + ", ".join(missing_cols)
                )

        if "scenarios" in existing_tables:
            cols = self._table_columns("scenarios")
            pk_cols = [name for name, row in cols.items() if row["pk"]]
            if pk_cols != ["scenario_name", "scenario_version"]:
                problems.append("table scenarios has unsupported primary key")

        if "scores" in existing_tables:
            cols = self._table_columns("scores")
            pk_cols = [name for name, row in cols.items() if row["pk"]]
            has_unique = pk_cols == ["box_id"]
            if not has_unique:
                for idx in self._conn.execute("PRAGMA index_list(scores)").fetchall():
                    if not idx["unique"] or ("partial" in idx.keys() and idx["partial"]):
                        continue
                    q = '"' + idx["name"].replace('"', '""') + '"'
                    indexed = [
                        r["name"]
                        for r in self._conn.execute(f"PRAGMA index_info({q})").fetchall()
                    ]
                    if indexed == ["box_id"]:
                        has_unique = True
                        break
            if not has_unique:
                problems.append("table scores missing unique key on box_id")

        if "audit_log" in existing_tables:
            cols = self._table_columns("audit_log")
            id_col = cols.get("id")
            row = self._conn.execute(
                "SELECT sql FROM sqlite_master "
                "WHERE type = 'table' AND name = 'audit_log'"
            ).fetchone()
            if (
                id_col is None
                or id_col["pk"] != 1
                or (id_col["type"] or "").upper() != "INTEGER"
                or not row
                or "AUTOINCREMENT" not in (row["sql"] or "").upper()
            ):
                problems.append("table audit_log missing INTEGER PRIMARY KEY AUTOINCREMENT id")
            elif {"mac", "prev_mac"} <= set(cols):
                unmac = self._conn.execute(
                    "SELECT 1 FROM audit_log WHERE mac IS NULL OR prev_mac IS NULL LIMIT 1"
                ).fetchone()
                if unmac is not None:
                    problems.append("table audit_log contains unchained rows without mac/prev_mac")

        if "team_members" in existing_tables:
            cols = self._table_columns("team_members")
            pk_cols = [name for name, row in cols.items() if row["pk"]]
            if pk_cols != ["player_id", "handle_norm"]:
                problems.append("table team_members has unsupported primary key")

        if problems:
            raise RuntimeError(
                "Legacy database schema is no longer supported ("
                + "; ".join(problems)
                + "). Start with a fresh database."
            )


    @contextlib.contextmanager
    def _reader(self):
        """Yield a SQLite connection for read-only queries.

        For file-backed WAL databases outside an active ``atomic()`` on this
        thread, uses one shared read-only connection guarded by
        ``_reader_lock`` so dashboard/leaderboard reads do not block behind
        concurrent write transactions. Inside ``atomic()`` or for ``:memory:``
        stores, uses the primary connection under ``self._lock`` so uncommitted
        writes remain visible.
        """
        tid = threading.get_ident()
        if (
            self._db_path == ":memory:"
            or self._conn_closed
            or (self._txn_depth > 0 and self._txn_owner_tid == tid)
        ):
            with self._lock:
                yield self._conn
            return

        with self._reader_lock:
            if self._conn_closed:
                with self._lock:
                    yield self._conn
                return
            rconn = self._reader_conn
            if rconn is None:
                rconn = sqlite3.connect(
                    self._db_path, timeout=5.0, check_same_thread=False
                )
                rconn.row_factory = sqlite3.Row
                rconn.execute("PRAGMA query_only=ON")
                rconn.execute("PRAGMA busy_timeout=5000")
                rconn.execute("PRAGMA temp_store=MEMORY")
                self._reader_conn = rconn
            try:
                yield rconn
            except sqlite3.ProgrammingError:
                # Store was closed concurrently while draining.
                self._reader_conn = None
                with self._lock:
                    yield self._conn

    def close(self) -> None:
        """Close the connection on the way out of the process.

        Only the engine's drain calls this. It checkpoints the WAL, so the next
        start does not replay it — the point of closing being that a reload
        spends as little time as possible with the port not yet serving.
        Idempotent; a daemon thread still running behind the drain gets a plain
        "closed database" error, which the sweep's own error handling already
        absorbs."""
        with self._reader_lock:
            with self._lock:
                if self._conn_closed:
                    return
                self._conn_closed = True
                rconn = self._reader_conn
                self._reader_conn = None
                if rconn is not None:
                    try:
                        rconn.close()
                    except sqlite3.Error:
                        pass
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
            if self._txn_depth == 0:
                self._txn_owner_tid = threading.get_ident()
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
                if self._txn_depth == 0:
                    self._txn_owner_tid = None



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
        with self._reader() as conn:
            row = conn.execute(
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

    _AUDIT_KEY_META = "audit_chain_key"
    _AUDIT_KEY_FP_META = "audit_chain_key_fp"
    _AUDIT_TRIM_GATE = "audit_trim_gate"

    def _audit_chain_key(self) -> bytes:
        """The stable HMAC key for the audit chain (H-07).

        Resolution order: ``HUITZILOPOCHTLI_AUDIT_KEY`` (kept outside the
        database, e.g. in root-only engine.env — the installer generates one on
        fresh hosts), else a generated key persisted in ``engine_meta`` so it
        survives restarts. The key is resolved once per process and cached;
        a fingerprint of the active key is stored so a key change between runs
        is reported loudly instead of silently breaking verification.

        Callers run inside a transaction that commits (Store init, add_audit,
        or an enclosing atomic()), so the meta writes persist atomically with
        the work that needed the key.
        """
        if self._audit_key_cache is not None:
            return self._audit_key_cache
        env = os.environ.get("HUITZILOPOCHTLI_AUDIT_KEY", "").strip()
        with self._lock:
            if env:
                key = env.encode("utf-8")
            else:
                row = self._conn.execute(
                    "SELECT value FROM engine_meta WHERE key = ?",
                    (self._AUDIT_KEY_META,)).fetchone()
                if row is not None:
                    stored = row["value"]
                else:
                    stored = secrets.token_hex(32)
                    self._conn.execute(
                        "INSERT INTO engine_meta (key, value) VALUES (?, ?)",
                        (self._AUDIT_KEY_META, stored))
                key = (bytes.fromhex(stored)
                       if re.fullmatch(r"[0-9a-fA-F]{64}", stored or "")
                       else str(stored).encode("utf-8"))
            fingerprint = hashlib.sha256(key).hexdigest()[:16]
            row = self._conn.execute(
                "SELECT value FROM engine_meta WHERE key = ?",
                (self._AUDIT_KEY_FP_META,)).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO engine_meta (key, value) VALUES (?, ?)",
                    (self._AUDIT_KEY_FP_META, fingerprint))
            elif row["value"] != fingerprint:
                print(
                    "WARNING: the audit chain key changed (fingerprint "
                    f"{row['value']} -> {fingerprint}); rows written under the "
                    "previous key will verify as broken. Keep "
                    "HUITZILOPOCHTLI_AUDIT_KEY stable across restarts.",
                    file=sys.stderr, flush=True)
                self._conn.execute(
                    "INSERT OR REPLACE INTO engine_meta (key, value) "
                    "VALUES (?, ?)", (self._AUDIT_KEY_FP_META, fingerprint))
        self._audit_key_cache = key
        return key

    def _insert_audit_locked(self, ts: float, actor: str, action: str,
                             competition_id: Optional[str],
                             player_id: Optional[str],
                             details_json: Optional[str],
                             remote_addr: Optional[str]) -> None:
        """Append one chained audit row; caller holds ``self._lock`` (H-07)."""
        key = self._audit_chain_key()
        row = self._conn.execute(
            "SELECT mac FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev_mac = (row["mac"] if row is not None and row["mac"]
                    else audit_chain.GENESIS_MAC)
        mac = audit_chain.chain_mac(
            key, prev_mac, ts, actor, action, competition_id, player_id,
            details_json, remote_addr)
        self._conn.execute(
            "INSERT INTO audit_log (ts, actor, action, competition_id, "
            "player_id, details_json, remote_addr, prev_mac, mac) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ts, actor, action, competition_id, player_id, details_json,
             remote_addr, prev_mac, mac))

    def _trim_audit_locked(self) -> None:
        """Bound audit_log growth by trimming the oldest rows (H-07).

        Runs inside add_audit's transaction. The append-only DELETE trigger
        admits this trim only while the ``audit_trim_gate`` row exists; the
        gate is written and cleared within this same uncommitted transaction,
        so no other connection ever observes it open. Ids are monotonic and
        trims are oldest-first, so the id span approximates the row count and
        the bound check needs no COUNT(*) scan.
        """
        bound = audit_chain.audit_retention()
        row = self._conn.execute(
            "SELECT MIN(id) AS lo, MAX(id) AS hi FROM audit_log").fetchone()
        if row is None or row["hi"] is None:
            return
        if row["hi"] - row["lo"] + 1 <= bound + audit_chain.trim_slack(bound):
            return
        cutoff = row["hi"] - bound
        deleted = 0
        self._conn.execute(
            "INSERT OR REPLACE INTO engine_meta (key, value) VALUES (?, '1')",
            (self._AUDIT_TRIM_GATE,))
        try:
            cur = self._conn.execute(
                "DELETE FROM audit_log WHERE id <= ?", (cutoff,))
            deleted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
        except sqlite3.Error as exc:
            # Do not take the audit write down if a retention trim fails.
            print(f"WARNING: audit retention trim failed: {exc}",
                  file=sys.stderr, flush=True)
        finally:
            self._conn.execute(
                "DELETE FROM engine_meta WHERE key = ?", (self._AUDIT_TRIM_GATE,))
        if deleted:
            # Leave a chained note so a dispute can see that history before a
            # cutoff was trimmed by policy, and when.
            self._insert_audit_locked(
                time.time(), "system", "audit_retention_trim", None, None,
                json.dumps({"deleted": deleted, "retention": bound,
                            "cutoff_id": cutoff}), None)

    def add_audit(self, actor: str, action: str,
                  competition_id: Optional[str] = None,
                  player_id: Optional[str] = None,
                  details_json: Optional[str] = None,
                  remote_addr: Optional[str] = None) -> None:
        with self._lock:
            self._insert_audit_locked(
                time.time(), actor, action, competition_id, player_id,
                details_json, remote_addr)
            self._trim_audit_locked()
            self._commit()

    def verify_audit_chain(self) -> dict:
        """Recompute the audit HMAC chain and report tamper evidence (H-07).

        Walks every row in id order. Each row's mac must match a recomputation
        over its stored prev_mac and content, and every row after the oldest
        retained one must link to its predecessor's mac (the oldest row is an
        anchor: a retention trim legitimately removes the chain prefix). A row
        missing its mac, a content mismatch, or a broken link is reported.
        Tail truncation (deleting the newest rows) is not detectable without an
        external anchor.
        """
        key = self._audit_chain_key()
        with self._reader() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        broken = []
        prev_mac: Optional[str] = None
        for index, row in enumerate(rows):
            mac = row["mac"]
            link = row["prev_mac"]
            if not mac or not link:
                broken.append({"id": row["id"], "reason": "missing chain mac"})
                prev_mac = mac
                continue
            expected = audit_chain.chain_mac(
                key, link, row["ts"], row["actor"], row["action"],
                row["competition_id"], row["player_id"], row["details_json"],
                row["remote_addr"])
            if not hmac.compare_digest(mac, expected):
                broken.append({"id": row["id"], "reason": "content mac mismatch"})
            elif index > 0 and prev_mac is not None and link != prev_mac:
                broken.append({"id": row["id"], "reason": "chain link mismatch"})
            # Continue from the stored mac so one bad row does not cascade
            # false positives over everything after it.
            prev_mac = mac
        return {
            "ok": not broken,
            "rows": len(rows),
            "broken_total": len(broken),
            "broken": broken[:50],
        }

    def list_audit(self, limit: int = 200,
                   competition_id: Optional[str] = None) -> list:
        with self._reader() as conn:
            if competition_id is None:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE competition_id = ? "
                    "ORDER BY id DESC LIMIT ?", (competition_id, limit)
                ).fetchall()
        return [AuditRecord(
            id=r["id"], ts=r["ts"], actor=r["actor"], action=r["action"],
            competition_id=r["competition_id"], player_id=r["player_id"],
            details_json=r["details_json"], remote_addr=r["remote_addr"],
            prev_mac=r["prev_mac"], mac=r["mac"],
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
