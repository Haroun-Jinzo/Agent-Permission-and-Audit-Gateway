from __future__ import annotations

import sqlite3
from pathlib import Path

from gateway.infra.repository import Repository, connect_database


def _migration_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "src" / "gateway" / "infra" / "db" / "migrations"


def test_repository_applies_all_migrations_once(tmp_path: Path) -> None:
    db_path = tmp_path / "gateway.sqlite3"

    Repository(db_path)
    Repository(db_path)

    with connect_database(db_path) as connection:
        versions = {
            row["version"] for row in connection.execute("SELECT version FROM schema_migrations")
        }
        token_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'agent_tokens'"
        ).fetchone()
        approval_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(approvals)")
        }

    assert versions == {
        "001_initial",
        "002_identiy_tokens",
        "003_approval_cancellation",
    }
    assert token_table is not None
    assert "cancelled_by" in approval_columns


def test_repository_upgrades_legacy_initial_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.sqlite3"
    migration = _migration_dir() / "001_initial.sql"

    with sqlite3.connect(db_path) as connection:
        connection.executescript(migration.read_text(encoding="utf-8"))

    Repository(db_path)

    with connect_database(db_path) as connection:
        versions = {
            row["version"] for row in connection.execute("SELECT version FROM schema_migrations")
        }
        token_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'agent_tokens'"
        ).fetchone()

    assert versions == {
        "001_initial",
        "002_identiy_tokens",
        "003_approval_cancellation",
    }
    assert token_table is not None
