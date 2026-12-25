from __future__ import annotations

import sqlite3
from pathlib import Path


class AgentScopeError(RuntimeError):
    """Raised when an agent attempts to access a resource outside its scope."""

    pass


def connect_database(db_path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(
        db_path,
        timeout=5.0,
        check_same_thread=True,
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


class Repository:
    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self.run_migrations()

    def run_migrations(self) -> None:
        """Apply each unapplied migration in order, including legacy databases."""
        migrations_dir = Path(__file__).resolve().parent / "db" / "migrations"
        migration_paths = sorted(migrations_dir.glob("[0-9][0-9][0-9]_*.sql"))
        if not migration_paths:
            raise RuntimeError(f"No database migrations found in {migrations_dir}")

        connection = connect_database(self._db_path)
        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.commit()

            for migration_path in migration_paths:
                version = migration_path.stem
                if connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = ?",
                    (version,),
                ).fetchone():
                    continue

                if self._legacy_migration_is_applied(connection, version):
                    connection.execute(
                        "INSERT INTO schema_migrations (version) VALUES (?)",
                        (version,),
                    )
                    connection.commit()
                    continue

                if not version.replace("_", "").isalnum():
                    raise RuntimeError(f"Invalid migration filename: {migration_path.name}")

                script = migration_path.read_text(encoding="utf-8")
                connection.executescript(
                    "BEGIN IMMEDIATE;\n"
                    f"{script}\n"
                    "INSERT INTO schema_migrations (version) "
                    f"VALUES ('{version}');\n"
                    "COMMIT;"
                )
        finally:
            connection.close()

    @staticmethod
    def _legacy_migration_is_applied(
        connection: sqlite3.Connection,
        version: str,
    ) -> bool:
        if version == "001_initial":
            return (
                connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'principals'"
                ).fetchone()
                is not None
            )

        if version == "002_identiy_tokens":
            tables = {
                str(row["name"])
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
            return {"agent_tokens", "operator_nonces"} <= tables

        if version == "003_approval_cancellation":
            columns = {
                str(row["name"]) for row in connection.execute("PRAGMA table_info(approvals)")
            }
            return "cancelled_by" in columns

        return False

    def for_agent(self, agent_id: str) -> ScopedRepository:
        if not agent_id:
            raise AgentScopeError("agent scope is required")
        return ScopedRepository(self._db_path, agent_id)


class ScopedRepository:
    def __init__(self, db_path: Path, agent_id: str) -> None:
        self._db_path = db_path
        self._agent_id = agent_id

    def list_tasks(self) -> list[sqlite3.Row]:
        with connect_database(self._db_path) as connection:
            return list(
                connection.execute(
                    "SELECT * FROM tasks WHERE agent_id = ?",
                    (self._agent_id,),
                )
            )

    def get_approval(self, approval_id: str) -> sqlite3.Row | None:
        with connect_database(self._db_path) as connection:
            row: sqlite3.Row | None = connection.execute(
                "SELECT * FROM approvals WHERE approval_id = ? AND agent_id = ?",
                (approval_id, self._agent_id),
            ).fetchone()
            return row
