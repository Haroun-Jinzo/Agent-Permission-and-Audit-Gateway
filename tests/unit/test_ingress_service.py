from __future__ import annotations

from datetime import UTC, datetime

import pytest

from gateway.decision.models import DataLabel, ToolCall
from gateway.execution.response_filter import FilteredResponse
from gateway.ingress.authenticator import (
    AuthenticatedAgent,
    AuthenticationError,
)
from gateway.ingress.rate_limiter import AgentLimits, RateLimiter, RateLimitExceeded
from gateway.ingress.service import IngressService


class FakeAuthenticator:
    def __init__(self, authenticated: AuthenticatedAgent) -> None:
        self.authenticated = authenticated
        self.calls: list[tuple[str, str]] = []

    def authenticate(self, *, token: str, task_id: str) -> AuthenticatedAgent:
        self.calls.append((token, task_id))
        return self.authenticated


class FakeToolExecutor:
    def __init__(self) -> None:
        self.calls: list[tuple[ToolCall, str]] = []
        self.response = FilteredResponse(
            data={"ok": True},
            labels=frozenset({DataLabel.PUBLIC}),
        )

    def execute(self, call: ToolCall, *, role: str) -> FilteredResponse:
        self.calls.append((call, role))
        return self.response


def make_authenticated_agent(
    *,
    agent_id: str = "agent-1",
    task_id: str = "task-1",
    limits: AgentLimits | None = None,
) -> AuthenticatedAgent:
    return AuthenticatedAgent(
        agent_id=agent_id,
        role_id="analyst-role",
        role_name="analyst",
        task_id=task_id,
        expires_at=datetime.now(UTC),
        limits=limits
        or AgentLimits(
            rate_limit_per_min=1,
            max_concurrent=1,
            max_pending_approvals=0,
        ),
    )


def make_call() -> ToolCall:
    return ToolCall(
        agent_id="agent-1",
        task_id="task-1",
        tool="echo",
        arguments={},
    )


def test_ingress_authenticates_then_applies_per_agent_limits() -> None:
    authenticated = FakeAuthenticator(make_authenticated_agent())
    executor = FakeToolExecutor()
    ingress = IngressService(
        authenticator=authenticated,
        rate_limiter=RateLimiter(),
        execution_service=executor,
    )

    response = ingress.execute(make_call(), token="agent-token")

    assert authenticated.calls == [("agent-token", "task-1")]
    assert executor.calls == [(make_call(), "analyst")]
    assert response is executor.response


def test_call_agent_must_match_authenticated_agent() -> None:
    authenticated = FakeAuthenticator(make_authenticated_agent(agent_id="other-agent"))
    executor = FakeToolExecutor()
    ingress = IngressService(
        authenticator=authenticated,
        rate_limiter=RateLimiter(),
        execution_service=executor,
    )

    with pytest.raises(AuthenticationError):
        ingress.execute(make_call(), token="agent-token")

    assert executor.calls == []


def test_rate_limited_call_does_not_reach_executor() -> None:
    authenticated = FakeAuthenticator(make_authenticated_agent())
    executor = FakeToolExecutor()
    ingress = IngressService(
        authenticator=authenticated,
        rate_limiter=RateLimiter(),
        execution_service=executor,
    )

    ingress.execute(make_call(), token="agent-token")

    with pytest.raises(RateLimitExceeded) as error:
        ingress.execute(make_call(), token="agent-token")

    assert error.value.limit_name == "requests_per_minute"
    assert len(executor.calls) == 1
