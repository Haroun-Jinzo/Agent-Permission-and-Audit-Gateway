from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from gateway.decision.models import DataLabel
from gateway.decision.taint import TaintTracker, TaskContext
from gateway.infra.repository import connect_database


@pytest.fixture
def task_database(tmp_path: Path) -> Path:
    db_path = tmp_path / "taint.sqlite"
    migrations_dir = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "gateway"
        / "infra"
        / "db"
        / "migrations"
    )
    migration = migrations_dir / "001_initial.sql"
    now = datetime.now(UTC)
    now_text = now.isoformat(timespec="microseconds").replace("+00:00", "Z")
    expires_text = (now + timedelta(hours=1)).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")

    with connect_database(db_path) as connection:
        connection.executescript(migration.read_text(encoding="utf-8"))
        connection.execute(
            """
            INSERT INTO principals (principal_id, kind, name, status, created_at)
            VALUES ('operator-1', 'admin', 'Test operator', 'active', ?)
            """,
            (now_text,),
        )
        connection.execute(
            """
            INSERT INTO roles (
                role_id, name, rate_limit_per_min, max_concurrent,
                max_pending_approvals
            ) VALUES ('role-1', 'analyst', 60, 2, 5)
            """
        )
        connection.execute(
            """
            INSERT INTO agents (
                agent_id, name, role_id, status, secret_hash,
                secret_created_at, created_by, created_at
            ) VALUES (
                'agent-1', 'Test agent', 'role-1', 'active', ?,
                ?, 'operator-1', ?
            )
            """,
            ("0" * 64, now_text, now_text),
        )
        connection.execute(
            """
            INSERT INTO tasks (
                task_id, agent_id, status, started_by, created_at, expires_at
            ) VALUES (
                'task-1', 'agent-1', 'open', 'operator-1', ?, ?
            )
            """,
            (now_text, expires_text),
        )

    return db_path


def test_task_context_labels_only_grow() -> None:
    context = TaskContext(
        "task-1",
        "agent-1",
        {DataLabel.PUBLIC},
    )

    context.add({DataLabel.CONFIDENTIAL})
    context.add({DataLabel.CONFIDENTIAL})

    assert context.has(DataLabel.PUBLIC)
    assert context.has(DataLabel.CONFIDENTIAL)
    assert context.labels == {
        DataLabel.PUBLIC,
        DataLabel.CONFIDENTIAL,
    }

    # Exposed labels should be an immutable snapshot, not the backing set.
    with pytest.raises(AttributeError):
        getattr(context.labels, "add")(DataLabel.SECRET)  # noqa: B009

    assert not hasattr(context, "labels_storage")


def test_add_rejects_invalid_labels_without_partial_update() -> None:
    context = TaskContext("task-1", "agent-1", {DataLabel.PUBLIC})

    with pytest.raises((TypeError, ValueError)):
        context.add([DataLabel.SECRET, "not-a-label"])  # type: ignore[list-item]

    assert context.labels == {DataLabel.PUBLIC}


def test_context_loads_owner_and_empty_labels(task_database: Path) -> None:
    context = TaintTracker(task_database).get_task_context("task-1")

    assert context.task_id == "task-1"
    assert context.agent_id == "agent-1"
    assert context.labels == frozenset()


def test_unknown_task_has_no_context(task_database: Path) -> None:
    with pytest.raises(ValueError, match="task"):
        TaintTracker(task_database).get_task_context("missing-task")


def test_record_result_persists_labels_and_is_idempotent(
    task_database: Path,
) -> None:
    tracker = TaintTracker(task_database)
    first_hash = "a" * 64

    tracker.record_result(
        "task-1",
        {DataLabel.CONFIDENTIAL, DataLabel.UNTRUSTED},
        source_call_hash=first_hash,
    )
    tracker.record_result(
        "task-1",
        {DataLabel.CONFIDENTIAL},
        source_call_hash="b" * 64,
    )

    # A new tracker proves the state came from the database, not memory.
    reloaded = TaintTracker(task_database).get_task_context("task-1")
    assert reloaded.labels == {
        DataLabel.CONFIDENTIAL,
        DataLabel.UNTRUSTED,
    }

    with connect_database(task_database) as connection:
        rows = connection.execute(
            """
            SELECT label, added_at, source_call_hash
            FROM task_labels
            WHERE task_id = ?
            """,
            ("task-1",),
        ).fetchall()

    assert {row["label"] for row in rows} == {
        "CONFIDENTIAL",
        "UNTRUSTED",
    }
    assert all(row["added_at"].endswith("Z") for row in rows)
    # The schema stores one provenance hash per (task, label); repeated
    # recording does not overwrite the first source hash.
    assert {row["source_call_hash"] for row in rows} == {first_hash}


def test_record_result_rejects_invalid_hash(task_database: Path) -> None:
    with pytest.raises(ValueError, match="source_call_hash"):
        TaintTracker(task_database).record_result(
            "task-1",
            {DataLabel.PUBLIC},
            source_call_hash="not-a-call-hash",
        )


def test_record_result_rejects_unknown_task(task_database: Path) -> None:
    with pytest.raises(ValueError, match="task"):
        TaintTracker(task_database).record_result(
            "missing-task",
            {DataLabel.PUBLIC},
            source_call_hash="a" * 64,
        )
