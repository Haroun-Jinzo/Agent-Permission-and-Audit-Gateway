from __future__ import annotations

from gateway.app import build_execution_service
from gateway.core.pipeline import Pipeline
from gateway.decision.policy_engine import PolicyEngine
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker


class EmptyCredentialProvider:
    def credential_for(self, role: str, tool: str) -> str | None:
        return None


def test_build_execution_service_constructs_pipeline(tmp_path) -> None:
    service = build_execution_service(
        db_path=tmp_path / "gateway.sqlite",
        policy_engine=PolicyEngine({"rules": []}, "test-policy@1"),
        registry=AdapterRegistry(),
        credential_broker=CredentialBroker(
            EmptyCredentialProvider(),
            credential_required_tools=(),
        ),
    )

    assert isinstance(service, Pipeline)
