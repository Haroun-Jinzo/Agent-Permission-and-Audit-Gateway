from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import uvicorn
from mcp import Client

from gateway.core.pipeline import PendingApproval
from gateway.decision.models import DataLabel, ToolCall, ToolManifest
from gateway.execution.adapters.base import ToolAdapter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.response_filter import FilteredResponse
from gateway.ingress.mcp_front_end import GatewayMcpFrontEnd
from gateway.ingress.service import IngressService


class EchoAdapter(ToolAdapter):
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool="echo",
            version=1,
            argument_schema={
                "type": "object",
                "properties": {"value": {"type": "string"}},
                "required": ["value"],
                "additionalProperties": False,
            },
        )

    def execute(self, call: ToolCall, credential: str) -> dict[str, str]:
        del credential
        return {"value": str(call.arguments["value"])}

    def classify_output(self, result: Any) -> set[DataLabel]:
        del result
        return {DataLabel.PUBLIC}


class FakeIngress:
    def __init__(self, result: FilteredResponse | PendingApproval) -> None:
        self.result = result
        self.calls: list[tuple[ToolCall, str]] = []

    def execute(self, call: ToolCall, *, token: str) -> FilteredResponse | PendingApproval:
        self.calls.append((call, token))
        return self.result


def make_front_end(
    result: FilteredResponse | PendingApproval,
) -> tuple[GatewayMcpFrontEnd, FakeIngress]:
    registry = AdapterRegistry()
    registry.register(EchoAdapter())
    ingress = FakeIngress(result)
    front_end = GatewayMcpFrontEnd(
        ingress=cast(IngressService, ingress),
        registry=registry,
        agent_id="agent-1",
        task_id="task-1",
        token="test-token",
    )
    return front_end, ingress


def test_mcp_lists_dynamic_tools_and_returns_structured_output() -> None:
    front_end, ingress = make_front_end(
        FilteredResponse(
            data={"value": "hello"},
            labels=frozenset({DataLabel.PUBLIC}),
        )
    )

    async def call() -> None:
        async with Client(front_end.server) as client:
            listed = await client.list_tools()
            assert len(listed.tools) == 1
            tool = listed.tools[0]
            assert tool.name == "echo"
            assert tool.input_schema["properties"]["approval_id"] == {
                "type": "string",
                "minLength": 1,
            }

            result = await client.call_tool("echo", {"value": "hello"})
            assert result.is_error is not True
            assert result.structured_content == {
                "status": "completed",
                "data": {"value": "hello"},
                "labels": ["PUBLIC"],
            }

    asyncio.run(call())
    assert ingress.calls[0][0].arguments == {"value": "hello"}
    assert ingress.calls[0][1] == "test-token"


def test_approval_retry_metadata_is_not_in_the_hashed_arguments() -> None:
    pending = PendingApproval(
        approval_id="approval-1",
        call_hash="0" * 64,
        decision_deadline=datetime.now(UTC) + timedelta(minutes=1),
    )
    front_end, ingress = make_front_end(pending)

    async def call() -> None:
        async with Client(front_end.server) as client:
            result = await client.call_tool(
                "echo",
                {"value": "hello", "approval_id": "approval-1"},
            )
        assert result.structured_content is not None
        assert result.structured_content["status"] == "approval_pending"

    asyncio.run(call())
    retry_call = ingress.calls[0][0]
    assert retry_call.approval_id == "approval-1"
    assert retry_call.arguments == {"value": "hello"}
    assert (
        retry_call.call_hash
        == ToolCall(
            agent_id="agent-1",
            task_id="task-1",
            tool="echo",
            arguments={"value": "hello"},
        ).call_hash
    )


def test_streamable_http_app_accepts_an_mcp_client() -> None:
    front_end, ingress = make_front_end(
        FilteredResponse(
            data={"value": "over-http"},
            labels=frozenset({DataLabel.PUBLIC}),
        )
    )

    async def call() -> None:
        server = uvicorn.Server(
            uvicorn.Config(
                front_end.streamable_http_app(),
                host="127.0.0.1",
                port=0,
                log_level="critical",
            )
        )
        server_task = asyncio.create_task(server.serve())
        try:
            for _ in range(500):
                if server.started:
                    break
                if server_task.done():
                    await server_task
                await asyncio.sleep(0.01)
            assert server.started
            port = server.servers[0].sockets[0].getsockname()[1]
            async with Client(f"http://127.0.0.1:{port}/mcp") as client:
                result = await client.call_tool("echo", {"value": "over-http"})
            assert result.structured_content == {
                "status": "completed",
                "data": {"value": "over-http"},
                "labels": ["PUBLIC"],
            }
        finally:
            server.should_exit = True
            await asyncio.wait_for(server_task, timeout=5)

    asyncio.run(call())
    assert ingress.calls[0][0].arguments == {"value": "over-http"}
