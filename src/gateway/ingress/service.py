from __future__ import annotations

from typing import Protocol

from gateway.decision.models import ToolCall
from gateway.execution.response_filter import FilteredResponse
from gateway.ingress.authenticator import (
    AuthenticatedAgent,
    AuthenticationError,
)
from gateway.ingress.rate_limiter import RateLimiter


class TokenAuthenticator(Protocol):
    def authenticate(
        self,
        *,
        token: str,
        task_id: str,
    ) -> AuthenticatedAgent: ...


class ToolExecutor(Protocol):
    def execute(self, call: ToolCall, *, role: str) -> FilteredResponse: ...


class IngressService:
    def __init__(
        self,
        *,
        authenticator: TokenAuthenticator,
        rate_limiter: RateLimiter,
        execution_service: ToolExecutor,
    ) -> None:
        self._authenticator = authenticator
        self._rate_limiter = rate_limiter
        self._execution_service = execution_service

    def execute(self, call: ToolCall, *, token: str) -> FilteredResponse:
        authenticated = self._authenticator.authenticate(
            token=token,
            task_id=call.task_id,
        )
        if authenticated.agent_id != call.agent_id or authenticated.task_id != call.task_id:
            raise AuthenticationError("authentication failed")

        self._rate_limiter.admit_request(
            authenticated.agent_id,
            authenticated.limits,
        )
        with self._rate_limiter.execution_slot(
            authenticated.agent_id,
            authenticated.limits,
        ):
            return self._execution_service.execute(
                call,
                role=authenticated.role_name,
            )
