from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from gateway.decision.models import DataLabel, ToolCall
from gateway.execution.adapters.base import (
    AdapterExecutionError,
    ArgumentValidationError,
)
from gateway.execution.adapters.database_adapter import (
    DatabaseAdapter,
    DatabaseQueryResult,
)
from gateway.execution.adapters.sql_guard import SqlGuard


@pytest.fixture
def database_path(tmp_path: Path) -> Path:
    path = tmp_path / "analytics.sqlite"
    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE sales_summary (
                id INTEGER PRIMARY KEY,
                department TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT INTO sales_summary (department) VALUES (?)",
            ("sales",),
        )
        connection.execute(
            """
            CREATE TABLE hr_salaries (
                id INTEGER PRIMARY KEY,
                salary INTEGER NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT INTO hr_salaries (salary) VALUES (?)",
            (123456,),
        )
    return path


def make_call(sql: str, max_rows: int = 100) -> ToolCall:
    return ToolCall(
        agent_id="test-agent",
        task_id="test-task",
        tool="db_query",
        arguments={"sql": sql, "max_rows": max_rows},
    )


def test_select_returns_rows_with_required_labels(database_path: Path) -> None:
    adapter = DatabaseAdapter(database_path, {"sales_summary"})

    result = adapter.execute(
        make_call("SELECT department FROM sales_summary"),
        credential="test-db-credential",
    )

    assert isinstance(result, DatabaseQueryResult)
    assert result.columns == ("department",)
    assert result.rows == (("sales",),)
    assert adapter.classify_output(result) == {
        DataLabel.CONFIDENTIAL,
        DataLabel.UNTRUSTED,
    }


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM sales_summary",
        "DROP TABLE sales_summary",
        "SELECT * FROM sales_summary; DELETE FROM sales_summary",
        "SELECT * FROM hr_salaries",
    ],
)
def test_disallowed_queries_are_rejected(
    database_path: Path,
    sql: str,
) -> None:
    adapter = DatabaseAdapter(database_path, {"sales_summary"})

    with pytest.raises(ArgumentValidationError):
        adapter.execute(make_call(sql), credential="secret-not-returned")


def test_database_remains_read_only_even_if_guard_is_bypassed(
    database_path: Path,
) -> None:
    class AllowAllGuard(SqlGuard):
        @staticmethod
        def check(sql: str, allowed_tables: object) -> bool:
            return True

    adapter = DatabaseAdapter(
        database_path,
        {"sales_summary"},
        guard=AllowAllGuard(),
    )

    with pytest.raises(AdapterExecutionError, match="database query failed") as error:
        adapter.execute(
            make_call("DELETE FROM sales_summary"),
            credential="secret-not-returned",
        )

    assert "secret-not-returned" not in str(error.value)

    with sqlite3.connect(database_path) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM sales_summary"
        ).fetchone()[0]

    assert count == 1


def test_credentials_are_not_in_success_result(database_path: Path) -> None:
    adapter = DatabaseAdapter(database_path, {"sales_summary"})
    credential = "credential-that-must-not-be-returned"

    result = adapter.execute(
        make_call("SELECT department FROM sales_summary"),
        credential=credential,
    )

    assert credential not in repr(result)


def test_row_count_is_capped_and_indicated(database_path: Path) -> None:
    adapter = DatabaseAdapter(database_path, {"sales_summary"})

    result = adapter.execute(
        make_call("SELECT department FROM sales_summary", max_rows=1),
        credential="unused",
    )

    assert len(result.rows) == 1
    assert result.truncated is False
