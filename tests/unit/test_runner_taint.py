from __future__ import annotations

from pathlib import Path
from typing import Any

from test_taint import task_database as task_database_fixture  # noqa: F401

from gateway.decision.models import (
    DataLabel,
    Decision,
    DecisionResult,
    ToolCall,
    ToolManifest,
)
from gateway.decision.taint import TaintTracker
from gateway.execution.adapters.base import ToolAdapter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker
from gateway.execution.runner import ToolExecutionService
from gateway.infra.repository import connect_database
from gateway.ingress.normalizer import RequestNormalizer


class EmptyCredentialProvider:
    def credential_for(self, role: str, tool: str) -> str | None:
        return None


class RecordingPolicy:
    def __init__(self) -> None:
        self.seen_labels: set[str] = set()

    def evaluate(
        self,
        call: ToolCall,
        manifest: ToolManifest,
        role: str,
        task_labels: tuple[str, ...] = (),
        derived: dict[str, Any] | None = None,
    ) -> DecisionResult:
        self.seen_labels = set(task_labels)
        return DecisionResult(
            decision=Decision.ALLOW,
            rule_id="TEST-ALLOW",
            reason="test policy allows call",
            policy_version="test-policy@1",
        )


class ResultAdapter(ToolAdapter):
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool="echo",
            version=1,
            argument_schema={
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False,
            },
            risk="low",
            default_output_labels=set(),
        )

    def execute(self, call: ToolCall, credential: str) -> dict[str, str]:
        return {"message": "tool output"}

    def classify_output(self, result: object) -> set[DataLabel]:
        return {DataLabel.PUBLIC}


def make_runner(database: Path, policy: RecordingPolicy) -> ToolExecutionService:
    registry = AdapterRegistry()
    registry.register(ResultAdapter())

    broker = CredentialBroker(
        EmptyCredentialProvider(),
        credential_required_tools=set(),
    )
    return ToolExecutionService(
        policy_engine=policy,  # type: ignore[arg-type]
        registry=registry,
        credential_broker=broker,
        normalizer=RequestNormalizer(),
        taint_tracker=TaintTracker(database),
    )


def test_runner_uses_and_persists_task_taint(
    task_database_fixture: Path,  # noqa: F811
) -> None:
    with connect_database(task_database_fixture) as connection:
        connection.execute(
            """
            INSERT INTO task_labels (
                task_id, label, added_at, source_call_hash
            ) VALUES (?, ?, ?, ?)
            """,
            ("task-1", "CONFIDENTIAL", "2026-12-13T10:00:00Z", "a" * 64),
        )

    policy = RecordingPolicy()
    runner = make_runner(task_database_fixture, policy)
    call = ToolCall(
        agent_id="agent-1",
        task_id="task-1",
        tool="echo",
        arguments={},
    )

    response = runner.execute(call, role="analyst")

    assert policy.seen_labels == {"CONFIDENTIAL"}
    assert response.labels == {
        DataLabel.PUBLIC,
        DataLabel.UNTRUSTED,
    }

    persisted = TaintTracker(task_database_fixture).get_task_context("task-1")
    assert persisted.labels == {
        DataLabel.CONFIDENTIAL,
        DataLabel.PUBLIC,
        DataLabel.UNTRUSTED,
    }
