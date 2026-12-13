from __future__ import annotations

from collections.abc import Collection

from gateway.ingress.normalizer import RequestNormalizer

import sqlglot
from sqlglot import exp

from gateway.decision.taint import TaintTracker

from gateway.decision.models import DataLabel, Decision, ToolCall
from gateway.decision.policy_engine import PolicyEngine
from gateway.execution.adapters.base import ToolAdapter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker
from gateway.execution.response_filter import (
    FilteredResponse,
    ResponseFilter,
)


class ToolExecutionDenied(PermissionError):
    """Raised when policy does not allow a tool call."""

def statement_type(call: ToolCall) -> str:
    parsed = sqlglot.parse_one(call.arguments["sql"], read="sqlite")
    return parsed.key.upper()

def referenced_tables(call: ToolCall) -> list[str]:
    parsed = sqlglot.parse_one(call.arguments["sql"], read="sqlite")
    cte_names = {
        cte.alias_or_name.casefold()
        for cte in parsed.find_all(exp.CTE)
        if cte.alias_or_name
    }
    return sorted({
        table.name.casefold()
        for table in parsed.find_all(exp.Table)
        if table.name.casefold() not in cte_names
    })

def build_request_normalizer() -> RequestNormalizer:
    return RequestNormalizer(
        path_roots={"read_file.path": "/data/shared"},
        fact_extractors={
            "statement_type": statement_type,
            "tables": referenced_tables,
        },
    )

class ToolExecutionService:
    def __init__(self, *, policy_engine: PolicyEngine, registry: AdapterRegistry, credential_broker: CredentialBroker, normalizer: RequestNormalizer, taint_tracker: TaintTracker,) -> None:
        self._policy_engine = policy_engine
        self._adapter_registry = registry
        self._credential_broker = credential_broker
        self._normalizer = normalizer
        self._taint_tracker = taint_tracker


    def execute(self, call: ToolCall, *, role: str,) -> FilteredResponse:
        adapter = self._adapter_registry.get(call.tool)
        manifest = adapter.manifest()


        normalized = self._normalizer.normalize(call, manifest)
        context = self._taint_tracker.get_task_context(normalized.call.task_id)

        if context.agent_id != normalized.call.agent_id:
            raise ToolExecutionDenied("Task does not belong to this agent")
        
        decision = self._policy_engine.evaluate(
            normalized.call,
            manifest,
            role,
            task_labels=tuple(label.value for label in context.labels),
            derived=dict(normalized.derived_facts),
        )

        if decision.decision is not Decision.ALLOW:
            raise ToolExecutionDenied(f"Tool call denied by policy ({decision.rule_id})")

        credential = self._credential_broker.resolve(role=role, tool=normalized.call.tool,)

        raw_result = adapter.execute(normalized.call, credential=credential)

        output_labels = adapter.classify_output(raw_result) | manifest.default_output_labels
        response = ResponseFilter(sensitive_fields=manifest.sensitive_fields).filter(raw_result, labels=output_labels, secrets=(credential,) if credential else (),)

        self._taint_tracker.record_result(normalized.call.task_id, response.labels, source_call_hash=normalized.call.call_hash,)

        return response


    def statement_type(call: ToolCall) -> str:
        parsed = sqlglot.parse_one(call.arguments["sql"], read="sqlite")
        return parsed.key.upper()


    def referenced_tables(call: ToolCall) -> list[str]:
        parsed = sqlglot.parse_one(call.arguments["sql"], read="sqlite")
        cte_names = {
            cte.alias_or_name.casefold()
            for cte in parsed.find_all(exp.CTE)
            if cte.alias_or_name
        }
        return sorted({
            table.name.casefold()
            for table in parsed.find_all(exp.Table)
            if table.name.casefold() not in cte_names
        })


    normalizer = RequestNormalizer(
        path_roots={"read_file.path": "/data/shared"},
        fact_extractors={
            "statement_type": statement_type,
            "tables": referenced_tables,
        },
    )