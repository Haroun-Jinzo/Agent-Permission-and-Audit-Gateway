from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from gateway.ingress.rate_limiter import (
    AgentLimits,
    RateLimiter,
    RateLimitExceeded,
)


def test_request_limit_is_a_sliding_window_per_agent() -> None:
    now = [0.0]
    limiter = RateLimiter(clock=lambda: now[0])
    limits = AgentLimits(
        rate_limit_per_min=2,
        max_concurrent=1,
        max_pending_approvals=1,
    )

    limiter.admit_request("agent-a", limits)
    limiter.admit_request("agent-a", limits)
    with pytest.raises(RateLimitExceeded) as error:
        limiter.admit_request("agent-a", limits)
    assert error.value.limit_name == "requests_per_minute"

    limiter.admit_request("agent-b", limits)
    now[0] = 60.0
    limiter.admit_request("agent-a", limits)


def test_execution_slot_is_released_after_exit_and_is_per_agent() -> None:
    limiter = RateLimiter()
    limits = AgentLimits(
        rate_limit_per_min=1,
        max_concurrent=1,
        max_pending_approvals=1,
    )

    def acquire_another_slot() -> None:
        with limiter.execution_slot("agent-a", limits):
            pass

    with limiter.execution_slot("agent-a", limits):
        with pytest.raises(RateLimitExceeded) as error:
            acquire_another_slot()
        assert error.value.limit_name == "concurrent_executions"

        with limiter.execution_slot("agent-b", limits):
            pass

    with limiter.execution_slot("agent-a", limits):
        pass


def test_execution_slot_is_released_when_work_raises() -> None:
    limiter = RateLimiter()
    limits = AgentLimits(
        rate_limit_per_min=1,
        max_concurrent=1,
        max_pending_approvals=0,
    )

    with (
        pytest.raises(RuntimeError, match="execution failed"),
        limiter.execution_slot("agent-a", limits),
    ):
        raise RuntimeError("execution failed")

    with limiter.execution_slot("agent-a", limits):
        pass


def test_execution_cap_is_atomic_between_threads() -> None:
    limiter = RateLimiter()
    limits = AgentLimits(
        rate_limit_per_min=1,
        max_concurrent=1,
        max_pending_approvals=0,
    )
    entered = Event()
    release = Event()

    def occupy_slot() -> None:
        with limiter.execution_slot("agent-a", limits):
            entered.set()
            if not release.wait(timeout=2):
                raise TimeoutError("test did not release the execution slot")

    with ThreadPoolExecutor(max_workers=1) as pool:
        holder = pool.submit(occupy_slot)
        try:
            assert entered.wait(timeout=2)
            with (
                pytest.raises(RateLimitExceeded) as error,
                limiter.execution_slot("agent-a", limits),
            ):
                pass
            assert error.value.limit_name == "concurrent_executions"
        finally:
            release.set()
        holder.result(timeout=2)


def test_pending_approval_reservation_lives_until_released() -> None:
    limiter = RateLimiter()
    limits = AgentLimits(
        rate_limit_per_min=1,
        max_concurrent=1,
        max_pending_approvals=1,
    )

    limiter.reserve_pending_approval("agent-a", "approval-1", limits)
    with pytest.raises(RateLimitExceeded) as error:
        limiter.reserve_pending_approval("agent-a", "approval-2", limits)
    assert error.value.limit_name == "pending_approvals"

    limiter.reserve_pending_approval("agent-b", "approval-2", limits)
    limiter.release_pending_approval("agent-a", "approval-1")
    limiter.reserve_pending_approval("agent-a", "approval-3", limits)


def test_agent_limits_reject_invalid_values() -> None:
    with pytest.raises(ValueError, match="rate_limit_per_min is outside its allowed range"):
        AgentLimits(
            rate_limit_per_min=0,
            max_concurrent=1,
            max_pending_approvals=0,
        )

    with pytest.raises(TypeError):
        AgentLimits(
            rate_limit_per_min=True,
            max_concurrent=1,
            max_pending_approvals=0,
        )
