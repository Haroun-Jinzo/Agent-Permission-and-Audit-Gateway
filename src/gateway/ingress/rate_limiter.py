from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Literal

_RATE_WINDOW_SECONDS = 60.0
LimitName = Literal["requests_per_minute", "concurrent_executions", "pending_approvals"]


class RateLimitExceeded(PermissionError):
    def __init__(self, limit_name: LimitName) -> None:
        super().__init__(f"agent exceeded its {limit_name} limit")
        self.limit_name = limit_name


@dataclass(frozen=True, slots=True)
class AgentLimits:
    rate_limit_per_min: int
    max_concurrent: int
    max_pending_approvals: int

    def __post_init__(self) -> None:
        for name in ("rate_limit_per_min", "max_concurrent", "max_pending_approvals"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be an integer")
            if value < 0 or (name != "max_pending_approvals" and value == 0):
                raise ValueError(f"{name} is outside its allowed range")


class RateLimiter:
    """Thread-safe, in-process admission limits tracked independently per agent."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._request_times: dict[str, deque[float]] = {}
        self._active_executions: dict[str, int] = {}
        self._pending_approvals: dict[str, set[str]] = {}
        self._approval_agents: dict[str, str] = {}

    def admit_request(self, agent_id: str, limits: AgentLimits) -> None:
        self._validate_identifier(agent_id, "agent_id")

        with self._lock:
            now = self._clock()
            request_times = self._request_times.get(agent_id, deque())
            cutoff = now - _RATE_WINDOW_SECONDS
            while request_times and request_times[0] <= cutoff:
                request_times.popleft()

            if len(request_times) >= limits.rate_limit_per_min:
                raise RateLimitExceeded("requests_per_minute")

            request_times.append(now)
            self._request_times[agent_id] = request_times

    @contextmanager
    def execution_slot(
        self,
        agent_id: str,
        limits: AgentLimits,
    ) -> Iterator[None]:
        self._validate_identifier(agent_id, "agent_id")

        with self._lock:
            active = self._active_executions.get(agent_id, 0)
            if active >= limits.max_concurrent:
                raise RateLimitExceeded("concurrent_executions")
            self._active_executions[agent_id] = active + 1

        try:
            yield
        finally:
            with self._lock:
                active = self._active_executions[agent_id]
                if active == 1:
                    del self._active_executions[agent_id]
                else:
                    self._active_executions[agent_id] = active - 1

    def reserve_pending_approval(
        self,
        agent_id: str,
        approval_id: str,
        limits: AgentLimits,
    ) -> None:
        self._validate_identifier(agent_id, "agent_id")
        self._validate_identifier(approval_id, "approval_id")

        with self._lock:
            if approval_id in self._approval_agents:
                raise ValueError("approval is already reserved")

            pending = self._pending_approvals.get(agent_id, set())
            if len(pending) >= limits.max_pending_approvals:
                raise RateLimitExceeded("pending_approvals")

            self._pending_approvals.setdefault(agent_id, set()).add(approval_id)
            self._approval_agents[approval_id] = agent_id

    def release_pending_approval(self, agent_id: str, approval_id: str) -> None:
        self._validate_identifier(agent_id, "agent_id")
        self._validate_identifier(approval_id, "approval_id")

        with self._lock:
            if self._approval_agents.get(approval_id) != agent_id:
                raise ValueError("approval is not reserved for this agent")

            del self._approval_agents[approval_id]
            pending = self._pending_approvals[agent_id]
            pending.remove(approval_id)
            if not pending:
                del self._pending_approvals[agent_id]

    @staticmethod
    def _validate_identifier(value: str, name: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")
