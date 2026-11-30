from __future__ import annotations

from collections.abc import Collection

from gateway.ingress.normalizer import RequestNormalizer

import sqlglot
from sqlglot import exp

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

class ToolExecutionService:
    def __init__(self, *, policy_engine: PolicyEngine, registry: AdapterRegistry, credential_broker: CredentialBroker, normalizer: RequestNormalizer,) -> None:
        self._policy_engine = policy_engine
        self._adapter_registry = registry
        self._credential_broker = credential_broker
        self._normalizer = normalizer


    def execute(self, call: ToolCall, *, role: str, task_labels: Collection[str] = (),) -> FilteredResponse:
        adapter = self._adapter_registry.get(call.tool)
        manifest = adapter.manifest()


        normalized = self._normalizer.normalize(call, manifest)

        decision = self._policy_engine.evaluate(
            normalized.call,
            manifest,
            role,
            tuple(task_labels),
        )

        if decision.decision is not Decision.ALLOW:
            raise ToolExecutionDenied(f"Tool call denied by policy ({decision.rule_id})")

        credential = self._credential_broker.resolve(role=role, tool=call.tool)

        raw_result = adapter.execute(normalized.call, credential=credential)

        labels = (adapter.classify_output(raw_result) | manifest.default_output_labels)

        response_filter = ResponseFilter(sensitive_fields=manifest.sensitive_fields,)

        return response_filter.filter(raw_result, labels=labels, secrets=(credential,) if credential else (),)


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