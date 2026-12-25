from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
from copy import deepcopy
from typing import Any

from mcp.server import Server, ServerRequestContext
from mcp.server.stdio import stdio_server
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp

from gateway.core.pipeline import PendingApproval
from gateway.decision.approvals import ApprovalError
from gateway.decision.models import ToolCall
from gateway.execution.adapters.base import ArgumentValidationError, ToolAdapter
from gateway.execution.adapters.registry import AdapterRegistry, UnknownToolError
from gateway.execution.response_filter import FilteredResponse
from gateway.ingress.authenticator import AuthenticationError
from gateway.ingress.rate_limiter import RateLimitExceeded
from gateway.ingress.service import IngressService

logger = logging.getLogger(__name__)

_APPROVAL_ID_ARGUMENT = "approval_id"


def _make_tool(adapter: ToolAdapter) -> Tool:
    manifest = adapter.manifest()
    schema = deepcopy(manifest.argument_schema)

    if schema.get("type") != "object":
        raise ValueError(f"{manifest.tool}: MCP input schema must have type object")

    properties = schema.setdefault("properties", {})
    if not isinstance(properties, dict):
        raise ValueError(f"{manifest.tool}: MCP input schema properties must be an object")

    if _APPROVAL_ID_ARGUMENT in properties:
        raise ValueError(
            f"{manifest.tool}: {_APPROVAL_ID_ARGUMENT!r} is reserved for approval retries"
        )

    properties[_APPROVAL_ID_ARGUMENT] = {"type": "string", "minLength": 1}

    return Tool(
        name=manifest.tool,
        description=f"Execute gateway tool {manifest.tool} (risk: {manifest.risk})",
        input_schema=schema,
    )


class GatewayMcpFrontEnd:
    def __init__(
        self,
        *,
        ingress: IngressService,
        registry: AdapterRegistry,
        agent_id: str,
        task_id: str,
        token: str,
    ) -> None:
        if not agent_id.strip() or not task_id.strip() or not token:
            raise ValueError("agent_id, task_id, and token must be configured")

        self._ingress = ingress
        self._agent_id = agent_id
        self._task_id = task_id
        self._token = token
        self._adapters = {adapter.manifest().tool: adapter for adapter in registry.list_adapters()}
        self._tools = [_make_tool(self._adapters[name]) for name in sorted(self._adapters)]
        self._server = Server(
            "agent-permission-gateway",
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
        )

    @property
    def server(self) -> Server:
        return self._server

    def streamable_http_app(self, *, custom_routes: list[Route] | None = None) -> ASGIApp:
        async def health(_request: Request) -> Response:
            return PlainTextResponse("ok")

        routes = [Route("/healthz", health, methods=["GET"])]
        if custom_routes:
            routes.extend(custom_routes)

        return self._server.streamable_http_app(
            custom_starlette_routes=routes,
            transport_security=TransportSecuritySettings(
                allowed_hosts=["gateway:*", "127.0.0.1:*", "localhost:*"],
                allowed_origins=[
                    "http://gateway:*",
                    "http://127.0.0.1:*",
                    "http://localhost:*",
                ],
            ),
        )

    async def _list_tools(
        self,
        _ctx: ServerRequestContext[Any, Any],
        _params: PaginatedRequestParams | None,
    ) -> ListToolsResult:
        return ListToolsResult(tools=self._tools)

    async def _call_tool(
        self,
        _ctx: ServerRequestContext[Any, Any],
        params: CallToolRequestParams,
    ) -> CallToolResult:
        if params.name not in self._adapters:
            return self._error(f"Unknown tool: {params.name}")

        arguments = params.arguments or {}
        call_arguments = dict(arguments)
        approval_id = call_arguments.pop(_APPROVAL_ID_ARGUMENT, None)
        if approval_id is not None and (
            not isinstance(approval_id, str) or not approval_id.strip()
        ):
            return self._error("approval_id must be non-empty text")

        try:
            call = ToolCall(
                agent_id=self._agent_id,
                task_id=self._task_id,
                tool=params.name,
                arguments=call_arguments,
                approval_id=approval_id,
            )
            result = await asyncio.to_thread(
                self._ingress.execute,
                call,
                token=self._token,
            )
        except AuthenticationError:
            return self._error("Authentication failed")
        except RateLimitExceeded as exc:
            return self._error(str(exc))
        except (
            ApprovalError,
            ArgumentValidationError,
            UnknownToolError,
            ValueError,
        ) as exc:
            return self._error(str(exc))
        except PermissionError as exc:
            return self._error(str(exc))
        except sqlite3.Error:
            logger.error("Gateway database operation failed for tool %s", params.name)
            return self._error("Gateway storage failed; the request was not completed")

        if isinstance(result, PendingApproval):
            payload: dict[str, Any] = {
                "status": "approval_pending",
                "approval_id": result.approval_id,
                "call_hash": result.call_hash,
                "decision_deadline": result.decision_deadline.isoformat(),
            }
            text = (
                "Approval pending. After it is approved, retry this tool call "
                f"with approval_id={result.approval_id!r}."
            )
        elif isinstance(result, FilteredResponse):
            payload = {
                "status": "completed",
                "data": result.data,
                "labels": sorted(label.value for label in result.labels),
            }
            text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

        return CallToolResult(
            content=[TextContent(type="text", text=text)],
            structured_content=payload,
        )

    @staticmethod
    def _error(message: str) -> CallToolResult:
        payload = {"status": "error", "error": message}
        return CallToolResult(
            content=[TextContent(type="text", text=message)],
            structured_content=payload,
            is_error=True,
        )

    async def serve_stdio(self) -> None:
        async with stdio_server() as (read_stream, write_stream):
            await self._server.run(
                read_stream,
                write_stream,
                self._server.create_initialization_options(),
            )
