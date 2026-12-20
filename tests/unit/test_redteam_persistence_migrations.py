"""Regression tests for upgrading databases written by older engine builds."""
import sqlite3

import pytest

from engine import store as store_module
from engine import store_records
from engine.store import Store


def _old_database(path, ddl):
    connection = sqlite3.connect(path)
    connection.executescript(ddl)
    connection.commit()
    connection.close()


def _columns(store, table):
    return [row[1] for row in store._conn.execute(f"PRAGMA table_info({table})")]


def test_redteam_persistence_name_normalizer_is_shared():
    assert store_module.normalize_name is store_records.normalize_name
    assert store_module.normalize_name("  Ada   Lovelace ") == "ada lovelace"


def test_redteam_persistence_old_scores_backfill_without_duplicate_column(tmp_path):
    path = tmp_path / "old-scores.sqlite3"
    _old_database(
        path,
        "CREATE TABLE scores ("
        "box_id TEXT, scenario_name TEXT, total INTEGER, updated_at REAL);"
        "INSERT INTO scores VALUES ('box-1', 'demo', 7, 123.0);",
    )

    store = Store(str(path))
    try:
        assert _columns(store, "scores").count("first_scored_at") == 1
        row = store._conn.execute(
            "SELECT total, first_scored_at FROM scores WHERE box_id = 'box-1'"
        ).fetchone()
        assert tuple(row) == (7, 123.0)

        # A real legacy upgrade must make the upsert conflict target usable,
        # not merely add the missing first_scored_at column.
        store.upsert_score("box-1", "demo", 9, updated_at=124.0)
        row = store._conn.execute(
            "SELECT total, updated_at, first_scored_at FROM scores "
            "WHERE box_id = 'box-1'"
        ).fetchone()
        assert tuple(row) == (9, 124.0, 123.0)
    finally:
        store.close()


def test_redteam_persistence_old_audit_log_rebuilds_autoincrement_and_append_only(
    tmp_path,
):
    path = tmp_path / "old-audit-log.sqlite3"
    _old_database(
        path,
        "CREATE TABLE audit_log (ts REAL, actor TEXT, action TEXT);"
        "INSERT INTO audit_log VALUES (1.0, 'old-a', 'old');"
        "INSERT INTO audit_log VALUES (2.0, 'old-b', 'older');"
        "CREATE TRIGGER audit_log_append_only_update "
        "BEFORE UPDATE ON audit_log BEGIN "
        "SELECT RAISE(ABORT, 'audit_log is append-only'); END;"
        "CREATE TRIGGER audit_log_append_only_delete "
        "BEFORE DELETE ON audit_log BEGIN "
        "SELECT RAISE(ABORT, 'audit_log is append-only'); END;",
    )

    store = Store(str(path))
    try:
        id_column = next(
            row for row in store._conn.execute("PRAGMA table_info(audit_log)")
            if row[1] == "id"
        )
        assert id_column[2].upper() == "INTEGER"
        assert id_column[5] == 1
        table_sql = store._conn.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE type = 'table' AND name = 'audit_log'"
        ).fetchone()[0]
        assert "AUTOINCREMENT" in table_sql.upper()

        # Both legacy rows survive with ids backfilled by SQLite.
        store.add_audit("new-a", "one")
        store.add_audit("new-b", "two")
        rows = store._conn.execute(
            "SELECT id, actor, action FROM audit_log ORDER BY id"
        ).fetchall()
        assert [tuple(row) for row in rows] == [
            (1, "old-a", "old"),
            (2, "old-b", "older"),
            (3, "new-a", "one"),
            (4, "new-b", "two"),
        ]

        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store._conn.execute(
                "UPDATE audit_log SET actor = 'changed' WHERE id = 1"
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store._conn.execute("DELETE FROM audit_log WHERE id = 1")
    finally:
        store.close()


def test_redteam_persistence_old_boxes_recovers_deferred_indexes(tmp_path):
    path = tmp_path / "old-boxes.sqlite3"
    _old_database(
        path,
        "CREATE TABLE boxes ("
        "box_id TEXT PRIMARY KEY, public_key TEXT NOT NULL, "
        "scenario_name TEXT NOT NULL, scenario_version INTEGER NOT NULL, "
        "enrolled_at REAL NOT NULL, last_seq INTEGER NOT NULL, "
        "last_boot_id TEXT, t0 REAL);"
        "INSERT INTO boxes VALUES "
        "('box-1', 'key', 'demo', 1, 1.0, 0, NULL, NULL);",
    )

    store = Store(str(path))
    try:
        columns = _columns(store, "boxes")
        assert "competition_id" in columns
        assert "player_id" in columns
        indexes = {
            row[1] for row in store._conn.execute(
                "SELECT type, name FROM sqlite_master WHERE type = 'index'"
            )
        }
        assert "idx_boxes_competition" in indexes
        assert "idx_boxes_player" in indexes
    finally:
        store.close()


def test_redteam_persistence_old_players_gain_reference_columns(tmp_path):
    path = tmp_path / "old-players.sqlite3"
    _old_database(
        path,
        "CREATE TABLE players ("
        "player_id TEXT PRIMARY KEY, competition_id TEXT NOT NULL, "
        "display_name TEXT NOT NULL, display_name_norm TEXT NOT NULL, "
        "status TEXT NOT NULL DEFAULT 'invited', joined_at REAL NOT NULL, "
        "claim_url TEXT, claim_uid TEXT);"
        "INSERT INTO players (player_id, competition_id, display_name, "
        "display_name_norm, status, joined_at, claim_url, claim_uid) "
        "VALUES ('player-1', 'missing-competition', 'Ada', 'ada', 'invited', 1.0, "
        "'https://portal.invalid/claim', 'claim-uid');",
    )

    store = Store(str(path))
    try:
        columns = _columns(store, "players")
        for column in ("claim_url", "claim_uid", "claim_ticket", "team_token_hash"):
            assert column in columns
        row = store._conn.execute(
            "SELECT claim_url, claim_uid, claim_ticket, team_token_hash "
            "FROM players WHERE player_id = 'player-1'"
        ).fetchone()
        assert tuple(row) == (
            "https://portal.invalid/claim", "claim-uid", None, None)
    finally:
        store.close()


def test_redteam_persistence_old_players_backfill_run_slot_reference_data(tmp_path):
    path = tmp_path / "old-reference-data.sqlite3"
    _old_database(
        path,
        "CREATE TABLE competitions ("
        "id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, "
        "scenario_name TEXT NOT NULL, scenario_version INTEGER NOT NULL, "
        "status TEXT NOT NULL DEFAULT 'draft', join_open INTEGER NOT NULL DEFAULT 0, "
        "max_players INTEGER NOT NULL, duration_s INTEGER NOT NULL, "
        "workshop_pool_code TEXT, created_at REAL NOT NULL);"
        "INSERT INTO competitions VALUES "
        "('comp-1', 'demo', 'Demo', 'sc', 1, 'live', 1, 10, 3600, "
        "'pool-code', 1.0);"
        "CREATE TABLE players ("
        "player_id TEXT PRIMARY KEY, competition_id TEXT NOT NULL, "
        "display_name TEXT NOT NULL, display_name_norm TEXT NOT NULL, "
        "status TEXT NOT NULL DEFAULT 'invited', joined_at REAL NOT NULL, "
        "started_at REAL, box_id TEXT, claim_url TEXT, claim_uid TEXT, "
        "claim_ticket TEXT, claim_expires_at REAL, claim_error TEXT, "
        "claim_attempts INTEGER NOT NULL DEFAULT 0, "
        "claim_last_attempt_at REAL, claim_last_poll_at REAL, box_released_at REAL);"
        "INSERT INTO players VALUES "
        "('player-1', 'comp-1', 'Ada', 'ada', 'running', 1.0, 2.0, 'box-1', "
        "'https://portal.invalid/claim', 'claim-uid', 'claim-ticket', 3.0, "
        "'claim-error', 2, 4.0, 5.0, 6.0);",
    )

    store = Store(str(path))
    try:
        row = store._conn.execute(
            "SELECT competition_id, scenario_name, box_id, claim_url, claim_uid, "
            "claim_ticket, claim_expires_at, claim_error, claim_attempts, "
            "claim_last_attempt_at, claim_last_poll_at, box_released_at "
            "FROM run_slots WHERE player_id = 'player-1'"
        ).fetchone()
        assert tuple(row) == (
            "comp-1", "sc", "box-1", "https://portal.invalid/claim",
            "claim-uid", "claim-ticket", 3.0, "claim-error", 2, 4.0, 5.0, 6.0,
        )
    finally:
        store.close()


def test_redteam_persistence_old_team_members_rebuild_uses_name_normalizer(tmp_path):
    path = tmp_path / "old-team-members.sqlite3"
    _old_database(
        path,
        "CREATE TABLE team_members ("
        "player_id TEXT, handle TEXT, added_at REAL);"
        "INSERT INTO team_members VALUES ('player-1', '  Ada   Lovelace ', 2.0);",
    )

    store = Store(str(path))
    try:
        row = store._conn.execute(
            "SELECT handle, handle_norm FROM team_members"
        ).fetchone()
        assert tuple(row) == ("  Ada   Lovelace ", "ada lovelace")
    finally:
        store.close()


def test_redteam_persistence_scenario_rebuild_preserves_pool_fields(tmp_path):
    path = tmp_path / "old-scenarios.sqlite3"
    _old_database(
        path,
        "CREATE TABLE scenarios ("
        "scenario_name TEXT NOT NULL, scenario_version INTEGER NOT NULL, "
        "rubric_json TEXT NOT NULL, adversary_json TEXT NOT NULL, "
        "uploaded_at REAL NOT NULL, services_json TEXT NOT NULL DEFAULT '[]', "
        "pool_json TEXT, PRIMARY KEY (scenario_name));"
        "INSERT INTO scenarios VALUES ("
        "'demo', 3, '{\"scenario_version\": 3}', '{}', 1.0, "
        "'[{\"name\": \"svc\"}]', '{\"code\": \"pool\"}');",
    )

    store = Store(str(path))
    try:
        row = store._conn.execute(
            "SELECT scenario_version, services_json, pool_json FROM scenarios"
        ).fetchone()
        assert tuple(row) == (
            3, '[{"name": "svc"}]', '{"code": "pool"}'
        )
    finally:
        store.close()


def test_redteam_persistence_startup_warning_only_for_existing_partial_db(
    tmp_path, capsys
):
    new_path = tmp_path / "new.sqlite3"
    store = Store(str(new_path))
    store.close()
    assert "existing database is missing expected table" not in capsys.readouterr().err

    old_path = tmp_path / "partial.sqlite3"
    _old_database(old_path, "CREATE TABLE unrelated (id INTEGER);")
    store = Store(str(old_path))
    store.close()
    warning = capsys.readouterr().err
    assert "existing database is missing expected table" in warning
    assert "boxes" in warning


def test_redteam_persistence_startup_warning_for_existing_empty_db(
    tmp_path, capsys
):
    path = tmp_path / "existing-empty.sqlite3"
    path.touch()

    store = Store(str(path))
    store.close()

    warning = capsys.readouterr().err
    assert "existing database is missing expected table" in warning
    assert "boxes" in warning
