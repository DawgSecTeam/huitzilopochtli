"""Regression tests ensuring legacy database schemas are rejected cleanly."""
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


def test_redteam_persistence_name_normalizer_is_shared():
    assert store_module.normalize_name is store_records.normalize_name
    assert store_module.normalize_name("  Ada   Lovelace ") == "ada lovelace"


def test_legacy_scores_schema_rejected(tmp_path):
    path = tmp_path / "old-scores.sqlite3"
    _old_database(
        path,
        "CREATE TABLE scores ("
        "box_id TEXT, scenario_name TEXT, total INTEGER, updated_at REAL);"
        "INSERT INTO scores VALUES ('box-1', 'demo', 7, 123.0);",
    )
    with pytest.raises(RuntimeError, match="no longer supported"):
        Store(str(path))


def test_legacy_audit_log_schema_rejected(tmp_path):
    path = tmp_path / "old-audit-log.sqlite3"
    _old_database(
        path,
        "CREATE TABLE audit_log (ts REAL, actor TEXT, action TEXT);"
        "INSERT INTO audit_log VALUES (1.0, 'old-a', 'old');",
    )
    with pytest.raises(RuntimeError, match="no longer supported"):
        Store(str(path))


def test_legacy_unchained_audit_rows_rejected(tmp_path):
    path = tmp_path / "unchained-audit.sqlite3"
    store = Store(str(path))
    store.close()
    conn = sqlite3.connect(str(path))
    conn.execute("DROP TRIGGER audit_log_append_only_update")
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, prev_mac, mac) "
        "VALUES (1.0, 'old-a', 'old', NULL, NULL)"
    )
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="no longer supported"):
        Store(str(path))


def test_legacy_unrelated_table_database_rejected(tmp_path):
    path = tmp_path / "unrelated.sqlite3"
    _old_database(path, "CREATE TABLE unrelated (id INTEGER);")
    with pytest.raises(RuntimeError, match="no longer supported"):
        Store(str(path))
