from __future__ import annotations

import pytest

from gateway.ingress.normalizer import RequestNormalizer

from gateway.execution.broker import (
    CredentialBroker,
    CredentialUnavailableError,
)

from gateway.decision.models import (
    DataLabel,
    Decision,
    ToolCall,
    ToolManifest,
)
from gateway.decision.policy_engine import PolicyEngine
from gateway.execution.adapters.base import ToolAdapter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker
from gateway.execution.runner import (
    ToolExecutionDenied,
    ToolExecutionService,
)
normalizer = RequestNormalizer(
    path_roots={"read_file.path": "/data/shared"},
)

class FakeCredentialProvider:
    def __init__(self, credentials: dict[tuple[str, str], str]) -> None:
        self.credentials = credentials
        self.calls: list[tuple[str, str]] = []

    def credential_for(self, role: str, tool: str) -> str | None:
        self.calls.append((role, tool))
        return self.credentials.get((role, tool))


class EchoAdapter(ToolAdapter):
    def __init__(self) -> None:
        self.executed = False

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
            default_output_labels={DataLabel.CONFIDENTIAL},
        )

    def execute(self, call: ToolCall, credential: str) -> dict[str, object]:
        self.executed = True
        return {
            "message": f"adapter accidentally included {credential}",
            "password": credential,
        }

    def classify_output(self, result: object) -> set[DataLabel]:
        return {DataLabel.PUBLIC}


def make_call() -> ToolCall:
    return ToolCall(
        agent_id="test-agent",
        task_id="test-task",
        tool="echo",
        arguments={},
    )


def make_runner(
    *,
    provider: FakeCredentialProvider,
    adapter: EchoAdapter,
    effect: str = "allow",
) -> ToolExecutionService:
    registry = AdapterRegistry()
    registry.register(adapter)

    policy = {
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
    }
    policy_engine = PolicyEngine(policy, "test-policy@1")

    broker = CredentialBroker(
        provider,
        credential_required_tools={"echo"},
    )

    return ToolExecutionService(
        policy_engine=policy_engine,
        registry=registry,
        credential_broker=broker,
    )


def test_runner_filters_adapter_result_and_preserves_labels() -> None:
    secret = "role-specific-test-secret"
    provider = FakeCredentialProvider(
        {("analyst", "echo"): secret}
    )
    adapter = EchoAdapter()
    runner = make_runner(provider=provider, adapter=adapter)

    response = runner.execute(make_call(), role="analyst")

    assert adapter.executed
    assert provider.calls == [("analyst", "echo")]
    assert secret not in repr(response.data)
    assert response.data["message"] == (
        "adapter accidentally included [REDACTED]"
    )
    assert response.data["password"] == "[REDACTED]"
    assert response.labels == {
        DataLabel.PUBLIC,
        DataLabel.CONFIDENTIAL,
        DataLabel.UNTRUSTED,
    }


def test_policy_denial_prevents_credential_lookup_and_execution() -> None:
    provider = FakeCredentialProvider(
        {("analyst", "echo"): "test-secret"}
    )
    adapter = EchoAdapter()
    runner = make_runner(
        provider=provider,
        adapter=adapter,
        effect="block",
    )

    try:
        runner.execute(make_call(), role="analyst")
    except ToolExecutionDenied:
        pass
    else:
        raise AssertionError("blocked tool call should be denied")

    assert provider.calls == []
    assert not adapter.executed


def test_missing_role_credential_fails_before_adapter_execution() -> None:
    provider = FakeCredentialProvider({})
    adapter = EchoAdapter()
    runner = make_runner(provider=provider, adapter=adapter)

    with pytest.raises(CredentialUnavailableError):
        runner.execute(make_call(), role="analyst")

    assert provider.calls == [("analyst", "echo")]
    assert not adapter.executed