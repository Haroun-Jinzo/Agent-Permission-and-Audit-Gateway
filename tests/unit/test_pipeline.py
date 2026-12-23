from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, cast

import pytest

from gateway.core.pipeline import (
    PendingApproval,
    Pipeline,
    ToolExecutionDenied,
)
from gateway.decision.approvals import ApprovalManager
from gateway.decision.models import DataLabel, ToolCall, ToolManifest
from gateway.decision.policy_engine import PolicyEngine
from gateway.decision.taint import TaintTracker, TaskContext
from gateway.evidence.audit import AuditEntry
from gateway.execution.adapters.base import ToolAdapter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker
from gateway.ingress.normalizer import RequestNormalizer


class FakeAdapter(ToolAdapter):
    def __init__(
        self,
        events: list[str],
        *,
        execution_error: Exception | None = None,
    ) -> None:
        self.events = events
        self.execution_error = execution_error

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
            sensitive_fields=["password"],
        )

    def execute(self, call: ToolCall, credential: str) -> dict[str, str]:
        self.events.append("execute")
        if self.execution_error is not None:
            raise self.execution_error
        return {"message": "ok", "password": credential}

    def classify_output(self, result: Any) -> set[DataLabel]:
        self.events.append("classify")
        return {DataLabel.PUBLIC}


class FakeCredentialBroker:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def resolve(self, *, role: str, tool: str) -> str:
        self.events.append("credential")
        return "test-secret"


class FakeTaintTracker:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.context = TaskContext("task-1", "agent-1")

    def get_task_context(self, task_id: str) -> TaskContext:
        assert task_id == self.context.task_id
        return self.context

    def record_result(
        self,
        task_id: str,
        labels: set[DataLabel],
        *,
        source_call_hash: str,
    ) -> None:
        assert task_id == self.context.task_id
        assert source_call_hash
        self.events.append("taint")


class FakeAuditSink:
    def __init__(
        self,
        events: list[str],
        *,
        fail_intent: bool = False,
        fail_success_outcome: bool = False,
    ) -> None:
        self.events = events
        self.fail_intent = fail_intent
        self.fail_success_outcome = fail_success_outcome
        self.entries: list[dict[str, Any]] = []

    def _entry(
        self,
        *,
        kind: str,
        fields: dict[str, Any],
        timestamp: str,
    ) -> AuditEntry:
        body = {"kind": kind, **fields}
        return AuditEntry(
            chain_id="agent-1",
            seq=len(self.entries) + 1,
            ts=timestamp,
            kind=kind,
            body=body,
            prev_hash="0" * 64,
            entry_hash="1" * 64,
        )

    def append_intent(
        self,
        *,
        fields: dict[str, Any],
        timestamp: str,
    ) -> AuditEntry:
        self.events.append("audit:INTENT")
        if self.fail_intent:
            raise sqlite3.DatabaseError("audit unavailable")

        self.entries.append({"kind": "INTENT", **fields})
        return self._entry(kind="INTENT", fields=fields, timestamp=timestamp)

    def append(
        self,
        *,
        kind: str,
        fields: dict[str, Any],
        timestamp: str,
    ) -> AuditEntry:
        outcome = fields.get("outcome", "")
        self.events.append(f"audit:{kind}:{outcome}")

        if self.fail_success_outcome and outcome == "success":
            raise OSError("outcome audit unavailable")

        self.entries.append({"kind": kind, **fields})
        return self._entry(kind=kind, fields=fields, timestamp=timestamp)


class FakeApprovalManager:
    def __init__(
        self,
        events: list[str],
        *,
        consume_result: bool = True,
    ) -> None:
        self.events = events
        self.consume_result = consume_result

    def create_pending(
        self,
        call: ToolCall,
        summary: str,
        *,
        risk: str,
    ) -> SimpleNamespace:
        self.events.append("approval:create")
        assert summary == "policy decision"
        assert risk == "low"
        return SimpleNamespace(
            approval_id="approval-1",
            decision_deadline=datetime.now(UTC) + timedelta(minutes=30),
        )

    def consume(self, approval_id: str, agent_id: str, call_hash: str) -> bool:
        self.events.append("approval:consume")
        assert approval_id == "approval-1"
        assert agent_id == "agent-1"
        assert len(call_hash) == 64
        return self.consume_result


def make_pipeline(
    effect: str = "allow",
    *,
    fail_intent: bool = False,
    fail_success_outcome: bool = False,
    execution_error: Exception | None = None,
    consume_result: bool = True,
) -> tuple[Pipeline, list[str], FakeAdapter, FakeAuditSink]:
    events: list[str] = []
    adapter = FakeAdapter(events, execution_error=execution_error)
    audit = FakeAuditSink(
        events,
        fail_intent=fail_intent,
        fail_success_outcome=fail_success_outcome,
    )

    registry = AdapterRegistry()
    registry.register(adapter)

    policy = PolicyEngine(
        {
            "rules": [
                {
                    "rule_id": "echo-rule",
                    "effect": effect,
                    "applies_to": {
                        "roles": ["analyst"],
                        "tools": ["echo"],
                    },
                    "when": {"all": []},
                }
            ]
        },
        policy_version="test-policy@1",
    )

    pipeline = Pipeline(
        policy_engine=policy,
        registry=registry,
        credential_broker=cast(CredentialBroker, FakeCredentialBroker(events)),
        normalizer=RequestNormalizer(),
        taint_tracker=cast(TaintTracker, FakeTaintTracker(events)),
        approval_manager=cast(
            ApprovalManager,
            FakeApprovalManager(events, consume_result=consume_result),
        ),
        audit_writer_factory=lambda _agent_id: audit,
    )
    return pipeline, events, adapter, audit


def make_call(*, approval_id: str | None = None) -> ToolCall:
    return ToolCall(
        agent_id="agent-1",
        task_id="task-1",
        tool="echo",
        arguments={},
        approval_id=approval_id,
    )


def test_allow_writes_intent_before_execution_and_outcome_after() -> None:
    pipeline, events, _adapter, audit = make_pipeline()

    response = pipeline.execute(make_call(), role="analyst")

    assert events == [
        "audit:INTENT",
        "credential",
        "execute",
        "classify",
        "taint",
        "audit:OUTCOME:success",
    ]
    assert response.data == {"message": "ok", "password": "[REDACTED]"}
    assert [entry["kind"] for entry in audit.entries] == ["INTENT", "OUTCOME"]


def test_intent_write_failure_prevents_credential_lookup_and_execution() -> None:
    pipeline, events, _adapter, audit = make_pipeline(fail_intent=True)

    with pytest.raises(sqlite3.DatabaseError, match="audit unavailable"):
        pipeline.execute(make_call(), role="analyst")

    assert events == ["audit:INTENT"]
    assert audit.entries == []


def test_block_writes_intent_and_outcome_without_execution() -> None:
    pipeline, events, adapter, audit = make_pipeline(effect="block")

    with pytest.raises(ToolExecutionDenied):
        pipeline.execute(make_call(), role="analyst")

    assert events == [
        "audit:INTENT",
        "audit:OUTCOME:not_executed",
    ]
    assert not adapter.events or "execute" not in adapter.events
    assert [entry["kind"] for entry in audit.entries] == ["INTENT", "OUTCOME"]
    assert audit.entries[-1]["reason"] == "blocked_by_policy"


def test_ask_creates_pending_approval_without_execution() -> None:
    pipeline, events, adapter, audit = make_pipeline(effect="ask")

    result = pipeline.execute(make_call(), role="analyst")

    assert events == [
        "audit:INTENT",
        "approval:create",
        "audit:APPROVAL_PENDING:",
    ]
    assert "execute" not in adapter.events
    assert [entry["kind"] for entry in audit.entries] == [
        "INTENT",
        "APPROVAL_PENDING",
    ]
    assert isinstance(result, PendingApproval)
    assert result.approval_id == "approval-1"


def test_approved_retry_consumes_approval_before_execution() -> None:
    pipeline, events, _adapter, audit = make_pipeline(effect="ask")

    result = pipeline.execute(make_call(approval_id="approval-1"), role="analyst")

    assert events == [
        "audit:INTENT",
        "approval:consume",
        "audit:APPROVAL_CONSUMED:",
        "credential",
        "execute",
        "classify",
        "taint",
        "audit:OUTCOME:success",
    ]
    assert result.data == {"message": "ok", "password": "[REDACTED]"}
    assert [entry["kind"] for entry in audit.entries] == [
        "INTENT",
        "APPROVAL_CONSUMED",
        "OUTCOME",
    ]


def test_invalid_approval_retry_is_denied_without_execution() -> None:
    pipeline, events, adapter, audit = make_pipeline(
        effect="ask",
        consume_result=False,
    )

    with pytest.raises(ToolExecutionDenied, match="approval is not valid"):
        pipeline.execute(make_call(approval_id="approval-1"), role="analyst")

    assert events == [
        "audit:INTENT",
        "approval:consume",
        "audit:APPROVAL_DENIED:",
    ]
    assert "execute" not in adapter.events
    assert audit.entries[-1]["reason"] == "not_approved_expired_used_or_mismatched"


def test_adapter_failure_writes_error_outcome_and_propagates() -> None:
    pipeline, events, _adapter, audit = make_pipeline(
        execution_error=RuntimeError("adapter failed"),
    )

    with pytest.raises(RuntimeError, match="adapter failed"):
        pipeline.execute(make_call(), role="analyst")

    assert events == [
        "audit:INTENT",
        "credential",
        "execute",
        "audit:OUTCOME:error",
    ]
    assert audit.entries[-1]["outcome"] == "error"


def test_success_outcome_audit_failure_does_not_return_response() -> None:
    pipeline, events, _adapter, _audit = make_pipeline(
        fail_success_outcome=True,
    )

    with pytest.raises(OSError, match="outcome audit unavailable"):
        pipeline.execute(make_call(), role="analyst")

    assert events[-2:] == [
        "audit:OUTCOME:success",
        "audit:OUTCOME:error",
    ]
