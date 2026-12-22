from __future__ import annotations

from collections.abc import Callable, Collection
from typing import Any, Protocol

from gateway.canonical import canonical_json, entry_hash, genesis_hash
from gateway.decision.models import (
    DataLabel,
    Decision,
    ToolCall,
    ToolManifest,
)

from gateway.decision.policy_engine import PolicyEngine
from gateway.decision.taint import TaintTracker
from gateway.evidence.audit import AuditEntry, AuditWriter, redact
from gateway.execution.adapters.base import ToolAdapter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker
from gateway.execution.response_filter import FilteredResponse, ResponseFilter
from gateway.identity.registry import format_timestamp, utc_now
from gateway.infra.repository import connect_database
from gateway.ingress.normalizer import RequestNormalizer


class AuditSink(Protocol):
    def append_intent(self, *, kind, fields: dict[str, Any], timestamp: str,) -> AuditEntry:
        allowed_kinds = {
            "REJECTED",
            "INTENT",
            "OUTCOME",
            "RECOVERY",
            "APPROVAL_PENDING",
            "APPROVAL_DECISION",
            "APPROVAL_CONSUMED",
            "APPROVAL_DENIED",
            "APPROVAL_EXPIRED",
            "APPROVAL_CANCELLED",
            "ADMIN_ACTION",
            "ANCHOR",
        }
        if kind not in allowed_kinds:
            raise ValueError(f"unsupported audit entry kind: {kind!r}")

        if not isinstance(fields, dict):
            raise TypeError("fields must be a dictionary")

        if not isinstance(timestamp, str) or not timestamp.strip():
            raise ValueError("timestamp must be non-empty text")

        reserved_fields = {"v", "chain_id", "seq", "ts", "kind"}
        conflicting_fields = reserved_fields.intersection(fields)
        if conflicting_fields:
            raise ValueError(
                f"audit fields cannot override reserved fields: "
                f"{sorted(conflicting_fields)}"
            )

        body_fields = redact(fields)

        with connect_database(self.db_path) as connection:
            # Locks out competing writers until both the entry and head update
            # commit, keeping the sequence number and hash chain consistent.
            connection.execute("BEGIN IMMEDIATE")

            head = connection.execute(
                """
                SELECT head_seq, head_hash
                FROM audit_heads
                WHERE chain_id = ?
                """,
                (self._agent_id,),
            ).fetchone()

            if head is None:
                seq = 1
                previous_hash = genesis_hash(self._agent_id)
            else:
                seq = int(head["head_seq"]) + 1
                previous_hash = str(head["head_hash"])

            body = {
                "v": 1,
                "chain_id": self._agent_id,
                "seq": seq,
                "ts": timestamp,
                "kind": kind,
                **body_fields,
            }
            serialized_body = canonical_json(body).decode("utf-8")
            current_hash = entry_hash(previous_hash, body)

            connection.execute(
                """
                INSERT INTO audit_entries (
                    chain_id, seq, ts, kind, call_hash, approval_id, body,
                    prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self._agent_id,
                    seq,
                    timestamp,
                    kind,
                    body.get("call_hash"),
                    body.get("approval_id"),
                    serialized_body,
                    previous_hash,
                    current_hash,
                ),
            )

            connection.execute(
                """
                INSERT INTO audit_heads (chain_id, head_seq, head_hash, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain_id) DO UPDATE SET
                    head_seq = excluded.head_seq,
                    head_hash = excluded.head_hash,
                    updated_at = excluded.updated_at
                """,
                (self._agent_id, seq, current_hash, timestamp),
            )

        # Exiting the connection context commits both writes. Any exception
        # before that rolls the transaction back.
        return AuditEntry(
            chain_id=self._agent_id,
            seq=seq,
            ts=timestamp,
            kind=kind,
            body=body,
            prev_hash=previous_hash,
            entry_hash=current_hash,
        )


    def append(self, *, kind: str, fields: dict[str, Any], timestamp: str,) -> AuditEntry:
        """Append INTENT; callers must not execute if this write fails."""

        return self.append(kind="INTENT", fields=fields, timestamp=timestamp,)

class ToolExecutionDenied(PermissionError):
    """Raised when policy blocks a tool call."""


class PipelineApprovalRequired(PermissionError):
    """Raised for ASK decisions until the approval path is integrated."""


class Pipeline:
    def __init__(self, *, policy_engine: PolicyEngine, registry: AdapterRegistry, credential_broker: CredentialBroker,
                 normalizer: RequestNormalizer, taint_tracker: TaintTracker, audit_writer_factory: Callable[[str], AuditSink],) -> None:

        self._policy_engine = policy_engine
        self._registry = registry
        self._credential_broker = credential_broker
        self._normalizer = normalizer
        self._taint_tracker = taint_tracker
        self._audit_writer_factory = audit_writer_factory

    def execute(self, call: ToolCall, *, role: str) -> FilteredResponse:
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

        audit = self._audit_writer_factory(normalized.call.agent_id)
        now = format_timestamp(utc_now())

        # No tool-side effects may happen until this append succeeds.
        audit.append_intent(
            fields={
                "task_id": normalized.call.task_id,
                "tool": normalized.call.tool,
                "call_hash": normalized.call.call_hash,
                "decision": decision.decision.value,
                "rule_ids": list(decision.rule_ids or (decision.rule_id,)),
                "policy_version": decision.policy_version,
            },
            timestamp=now,
        )

        if decision.decision is Decision.BLOCK:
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
            raise ToolExecutionDenied(f"tool call denied by policy ({decision.rule_id}): {decision.reason}")

        if decision.decision is Decision.ASK:
            audit.append(
                kind="OUTCOME",
                fields={
                    "task_id": normalized.call.task_id,
                    "tool": normalized.call.tool,
                    "call_hash": normalized.call.call_hash,
                    "outcome": "not_executed",
                    "reason": "approval_required",
                },
                timestamp=format_timestamp(utc_now())
            )
            raise PipelineApprovalRequired(f"approval required by policy ({decision.rule_id})")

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

    def _execute_allowed(self, call: ToolCall, manifest: ToolManifest, adapter: ToolAdapter, role: str, audit: AuditSink,) -> FilteredResponse:
        credential = self._credential_broker.resolve(role= role, tool=call.tool,)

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



        