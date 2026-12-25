from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gateway.decision.models import DataLabel, ToolCall, ToolManifest
from gateway.execution.adapters.base import (
    AdapterExecutionError,
    ArgumentValidationError,
    ToolAdapter,
)
from gateway.execution.adapters.sql_guard import SqlGuard


@dataclass(frozen=True, slots=True)
class DatabaseQueryResult:
    columns: tuple[str, ...]
    rows: tuple[tuple[Any, ...], ...]
    truncated: bool
    labels: frozenset[DataLabel]


class DatabaseAdapter(ToolAdapter):
    """Run allow listed SELECT queries using read-only SQLite database connection"""

    _MAX_ROWS = 1000
    _MAX_SQL_LENGTH = 4000

    def __init__(
        self,
        db_path: str | Path,
        allowed_tables: set[str] | frozenset[str],
        guard: SqlGuard | None = None,
    ) -> None:
        path = Path(db_path).resolve(strict=True)
        if not path.is_file():
            raise ValueError("db_path must identify an existing database file")

        if not allowed_tables:
            raise ValueError("allowed_tables must not be empty")

        if not all(isinstance(table, str) and table.strip() for table in allowed_tables):
            raise ValueError("allowed_tables must contain non-empty table names")

        self._db_path = path
        self._allowed_tables = frozenset(allowed_tables)
        self.guard = guard if guard is not None else SqlGuard()

    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool="db_query",
            version=1,
            argument_schema={
                "type": "object",
                "properties": {
                    "sql": {"type": "string", "minLength": 1, "maxLength": self._MAX_SQL_LENGTH},
                    "max_rows": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": self._MAX_ROWS,
                    },
                },
                "required": ["sql", "max_rows"],
                "additionalProperties": False,
            },
            risk="medium",
            external_sink=False,
            sensitive_fields=[],
            derived_facts=["statement_type", "tables"],
            default_output_labels={
                DataLabel.CONFIDENTIAL,
                DataLabel.UNTRUSTED,
            },
        )

    def execute(self, call: ToolCall, credential: str) -> DatabaseQueryResult:
        # SQLite file access has no credentials. Do not return or log this argument.
        del credential

        if call.tool != "db_query":
            raise ArgumentValidationError("DatabaseAdapter only supports db_query")

        self.validate(call.arguments)

        sql = call.arguments["sql"]
        max_rows = call.arguments["max_rows"]

        if not self.guard.check(sql, self._allowed_tables):
            raise ArgumentValidationError("SQL Query is not allowed")

        try:
            with self._connect_read_only() as connection:
                cursor = connection.execute(sql)
                if cursor.description is None:
                    raise AdapterExecutionError("database query did return columns")

                columns = tuple(column[0] for column in cursor.description)
                fetched_rows = cursor.fetchmany(max_rows + 1)

        except sqlite3.Error as exc:
            # Avoid including SQL or credentials in outward-facing error.
            raise AdapterExecutionError("database query failed") from exc

        truncated = len(fetched_rows) > max_rows
        rows = tuple(tuple(row) for row in fetched_rows[:max_rows])

        return DatabaseQueryResult(
            columns=columns,
            rows=rows,
            truncated=truncated,
            labels=frozenset(self.manifest().default_output_labels),
        )

    def classify_output(self, result: DatabaseQueryResult) -> set[DataLabel]:
        if not isinstance(result, DatabaseQueryResult):
            raise TypeError("result must be a DatabaseQueryResult")
        return set(result.labels)

    def _connect_read_only(self) -> sqlite3.Connection:
        uri = f"{self._db_path.as_uri()}?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5.0)
        connection.row_factory = sqlite3.Row

        try:
            connection.execute("PRAGMA query_only = ON")
            connection.set_authorizer(self._authorize_read_only)
        except sqlite3.Error:
            connection.close()
            raise

        return connection

    @staticmethod
    def _authorize_read_only(
        action: int,
        arg1: str | None,
        arg2: str | None,
        database_name: str | None,
        source: str | None,
    ) -> int:
        del arg1, arg2, database_name, source

        allowed_actions = {
            sqlite3.SQLITE_SELECT,
            sqlite3.SQLITE_READ,
            sqlite3.SQLITE_FUNCTION,
            sqlite3.SQLITE_RECURSIVE,
        }
        return sqlite3.SQLITE_OK if action in allowed_actions else sqlite3.SQLITE_DENY
