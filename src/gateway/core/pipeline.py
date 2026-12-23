from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from gateway.decision.approvals import ApprovalManager
from gateway.decision.models import (
    Decision,
    ToolCall,
    ToolManifest,
)
from gateway.decision.policy_engine import PolicyEngine
from gateway.decision.taint import TaintTracker
from gateway.evidence.audit import AuditEntry
from gateway.execution.adapters.base import ToolAdapter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker
from gateway.execution.response_filter import FilteredResponse, ResponseFilter
from gateway.identity.registry import format_timestamp, utc_now
from gateway.ingress.normalizer import RequestNormalizer


class AuditSink(Protocol):
    def append_intent(
        self,
        *,
        fields: dict[str, Any],
        timestamp: str,
    ) -> AuditEntry: ...

    def append(
        self,
        *,
        kind: str,
        fields: dict[str, Any],
        timestamp: str,
    ) -> AuditEntry: ...


class ToolExecutionDenied(PermissionError):
    """Raised when policy blocks a tool call."""


@dataclass(frozen=True, slots=True)
class PendingApproval:
    approval_id: str
    call_hash: str
    decision_deadline: datetime


PipelineResult = FilteredResponse | PendingApproval


class Pipeline:
    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        registry: AdapterRegistry,
        credential_broker: CredentialBroker,
        normalizer: RequestNormalizer,
        taint_tracker: TaintTracker,
        approval_manager: ApprovalManager,
        audit_writer_factory: Callable[[str], AuditSink],
    ) -> None:

        self._policy_engine = policy_engine
        self._registry = registry
        self._credential_broker = credential_broker
        self._normalizer = normalizer
        self._taint_tracker = taint_tracker
        self._approval_manager = approval_manager
        self._audit_writer_factory = audit_writer_factory

    def execute(self, call: ToolCall, *, role: str) -> PipelineResult:
        adapter = self._registry.get(call.tool)
        manifest = adapter.manifest()

        normalized = self._normalizer.normalize(call, manifest)
        task_context = self._taint_tracker.get_task_context(normalized.call.task_id)

        if task_context.agent_id != normalized.call.agent_id:
            raise PermissionError("task does not belong to this agent")

        decision = self._policy_engine.evaluate(
            normalized.call,
            manifest,
            role,
            task_labels=tuple(label.value for label in task_context.labels),
            derived=dict(normalized.derived_facts),
        )
        policy_decision = Decision(decision.decision)

        audit = self._audit_writer_factory(normalized.call.agent_id)
        now = format_timestamp(utc_now())

        # No tool-side effects may happen until this append succeeds.
        audit.append_intent(
            fields={
                "task_id": normalized.call.task_id,
                "tool": normalized.call.tool,
                "call_hash": normalized.call.call_hash,
                "decision": policy_decision.value,
                "rule_ids": list(decision.rule_ids or (decision.rule_id,)),
                "policy_version": decision.policy_version,
            },
            timestamp=now,
        )

        if policy_decision is Decision.BLOCK:
            audit.append(
                kind="OUTCOME",
                fields={
                    "task_id": normalized.call.task_id,
                    "tool": normalized.call.tool,
                    "call_hash": normalized.call.call_hash,
                    "outcome": "not_executed",
                    "reason": "blocked_by_policy",
                },
                timestamp=format_timestamp(utc_now()),
            )
            if normalized.call.approval_id is not None:
                audit.append(
                    kind="APPROVAL_DENIED",
                    fields={
                        "approval_id": normalized.call.approval_id,
                        "task_id": normalized.call.task_id,
                        "call_hash": normalized.call.call_hash,
                        "reason": "blocked_by_current_policy",
                    },
                    timestamp=format_timestamp(utc_now()),
                )
            raise ToolExecutionDenied(
                f"tool call denied by policy ({decision.rule_id}): {decision.reason}"
            )

        if policy_decision is Decision.ASK:
            if normalized.call.approval_id is None:
                approval = self._approval_manager.create_pending(
                    normalized.call,
                    decision.reason,
                    risk=manifest.risk,
                )
                audit.append(
                    kind="APPROVAL_PENDING",
                    fields={
                        "approval_id": approval.approval_id,
                        "task_id": normalized.call.task_id,
                        "tool": normalized.call.tool,
                        "call_hash": normalized.call.call_hash,
                        "decision_deadline": format_timestamp(approval.decision_deadline),
                    },
                    timestamp=format_timestamp(utc_now()),
                )
                return PendingApproval(
                    approval_id=approval.approval_id,
                    call_hash=normalized.call.call_hash,
                    decision_deadline=approval.decision_deadline,
                )

            approval_id = normalized.call.approval_id
            if not self._approval_manager.consume(
                approval_id,
                normalized.call.agent_id,
                normalized.call.call_hash,
            ):
                audit.append(
                    kind="APPROVAL_DENIED",
                    fields={
                        "approval_id": approval_id,
                        "task_id": normalized.call.task_id,
                        "call_hash": normalized.call.call_hash,
                        "reason": "not_approved_expired_used_or_mismatched",
                    },
                    timestamp=format_timestamp(utc_now()),
                )
                raise ToolExecutionDenied("approval is not valid for this call")

            audit.append(
                kind="APPROVAL_CONSUMED",
                fields={
                    "approval_id": approval_id,
                    "task_id": normalized.call.task_id,
                    "call_hash": normalized.call.call_hash,
                },
                timestamp=format_timestamp(utc_now()),
            )

        try:
            return self._execute_allowed(
                normalized.call,
                manifest,
                adapter,
                role,
                audit,
            )
        except Exception as execution_error:
            try:
                audit.append(
                    kind="OUTCOME",
                    fields={
                        "task_id": normalized.call.task_id,
                        "tool": normalized.call.tool,
                        "call_hash": normalized.call.call_hash,
                        "outcome": "error",
                        "reason": "execution_failed",
                    },
                    timestamp=format_timestamp(utc_now()),
                )
            except Exception as audit_error:
                raise audit_error from execution_error
            raise

    def _execute_allowed(
        self,
        call: ToolCall,
        manifest: ToolManifest,
        adapter: ToolAdapter,
        role: str,
        audit: AuditSink,
    ) -> FilteredResponse:
        credential = self._credential_broker.resolve(
            role=role,
            tool=call.tool,
        )

        raw_result = adapter.execute(call, credential=credential)

        output_labels = adapter.classify_output(raw_result) | manifest.default_output_labels
        response = ResponseFilter(
            sensitive_fields=manifest.sensitive_fields,
        ).filter(
            raw_result,
            labels=output_labels,
            secrets=(credential,) if credential else (),
        )

        # record_result currently accepts set[DataLabel], while filtered
        # response labels are immutable.
        self._taint_tracker.record_result(
            call.task_id,
            set(response.labels),
            source_call_hash=call.call_hash,
        )

        audit.append(
            kind="OUTCOME",
            fields={
                "task_id": call.task_id,
                "tool": call.tool,
                "call_hash": call.call_hash,
                "outcome": "success",
            },
            timestamp=format_timestamp(utc_now()),
        )
        return response
