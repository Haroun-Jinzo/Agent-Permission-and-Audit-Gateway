from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from collections.abc import Iterable
from gateway.decision.models import DataLabel
from gateway.infra.repository import connect_database

from enum import Enum

class TaskContext:
    def __init__(self, task_id: str, agent_id: str, labels: Iterable[DataLabel] = ()):
        if not task_id or not task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        if not agent_id or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        self.task_id = task_id
        self.agent_id = agent_id
        self._labels: set[DataLabel] = set()
        self.add(labels)

    @property
    def labels(self) -> frozenset[DataLabel]:
        return frozenset(self._labels)

    def add(self, labels: Iterable[DataLabel]) -> None:
        if labels is None or isinstance(labels, (str, bytes)):
            raise TypeError("labels must be an iterable of DataLabel values")

        new_labels = tuple(labels)
        if not all(isinstance(label, DataLabel) for label in new_labels):
            raise TypeError("labels must contain only DataLabel values")

        self._labels.update(new_labels)

    def has(self, label: DataLabel) -> bool:
        if not isinstance(label, DataLabel):
            raise TypeError("label must be a DataLabel")
        return label in self._labels
    
class TaintTracker:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)

    def get_task_context(self, task_id: str) -> TaskContext:
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        
        with connect_database(self.db_path) as connection:
            cursor = connection.execute(
                "SELECT agent_id FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()

            if cursor is None:
                raise ValueError("task not found")

            rows = connection.execute(
                "SELECT label FROM task_labels WHERE task_id = ?",
                (task_id,),
            ).fetchall()

        labels = {DataLabel(row["label"]) for row in rows}
        return TaskContext(task_id, str(cursor["agent_id"]), labels)

    def record_result(self, task_id: str, labels: set[DataLabel], *, source_call_hash: str,) -> None:
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        if (
            not isinstance(source_call_hash, str)
            or len(source_call_hash) != 64
            or any(char not in "0123456789abcdef" for char in source_call_hash.lower())
        ):
            raise ValueError("source_call_hash must be a 64-character hex hash")
        if labels is None or isinstance(labels, (str, bytes)):
            raise TypeError("labels must be an iterable of DataLabel values")

        new_labels = tuple(labels)
        if not all(isinstance(label, DataLabel) for label in new_labels):
            raise TypeError("labels must contain only DataLabel values")

        added_at = (
            datetime.now(timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )

        with connect_database(self.db_path) as connection:
            task = connection.execute(
                "SELECT 1 FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if task is None:
                raise ValueError("task not found")

            connection.executemany(
                """
                INSERT INTO task_labels (
                    task_id, label, added_at, source_call_hash
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(task_id, label) DO NOTHING
                """,
                [
                    (task_id, label.value, added_at, source_call_hash)
                    for label in new_labels
                ],
            )