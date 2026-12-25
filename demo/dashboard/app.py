from __future__ import annotations

import asyncio
import json
import logging
import os
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

import uvicorn
from mcp import Client
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

logger = logging.getLogger(__name__)

_MCP_URL = os.environ.get("GATEWAY_MCP_URL", "http://gateway:8000/mcp")
_ALLOWED_HOSTS = {"127.0.0.1:3000", "localhost:3000"}
_ALLOWED_ORIGINS = {"http://127.0.0.1:3000", "http://localhost:3000"}

# These actions are intentionally fixed; do not accept tool arguments from the browser.
_ACTIONS: dict[str, tuple[str, dict[str, Any]]] = {
    "read-public-file": (
        "read_file",
        {"path": "/data/shared/public/readme.txt"},
    ),
    "query-sales": (
        "db_query",
        {
            "sql": "SELECT month, revenue_cents FROM sales_summary ORDER BY month",
            "max_rows": 10,
        },
    ),
    "send-internal-email": (
        "send_email",
        {
            "to": ["demo@example.test"],
            "subject": "Dashboard demo",
            "body": "Synthetic message sent through the gateway.",
        },
    ),
    "request-external-email": (
        "send_email",
        {
            "to": ["external@example.org"],
            "subject": "Approval demo",
            "body": "Synthetic external message; approval is required.",
        },
    ),
}

_ACTION_LOCK = asyncio.Lock()

_SNAPSHOT_URL = os.environ.get(
    "GATEWAY_DASHBOARD_SNAPSHOT_URL",
    "http://gateway:8000/demo/dashboard/snapshot",
)
_TEMPLATE_PATH = Path(__file__).with_name("templates") / "index.html"


def _fetch_snapshot(after: int) -> dict[str, Any]:
    endpoint = urlsplit(_SNAPSHOT_URL)
    if (
        endpoint.scheme != "http"
        or endpoint.hostname not in {"gateway", "localhost", "127.0.0.1"}
        or endpoint.username is not None
        or endpoint.password is not None
        or endpoint.query
        or endpoint.fragment
    ):
        raise ValueError("dashboard snapshot URL must target the local gateway over HTTP")

    connection = HTTPConnection(endpoint.hostname, endpoint.port or 80, timeout=3)
    try:
        target = f"{endpoint.path}?{urlencode({'after': after})}"
        connection.request("GET", target, headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"gateway returned HTTP {response.status}")
        payload = json.loads(response.read())
    finally:
        connection.close()

    if not isinstance(payload, dict):
        raise ValueError("gateway returned an invalid dashboard snapshot")
    return payload


def dashboard(_request: Request) -> HTMLResponse:
    return HTMLResponse(_TEMPLATE_PATH.read_text(encoding="utf-8"))


async def snapshot(request: Request) -> JSONResponse:
    try:
        after = int(request.query_params.get("after", "0"))
    except ValueError:
        return JSONResponse({"error": "after must be a non-negative integer"}, status_code=400)

    if after < 0:
        return JSONResponse({"error": "after must be a non-negative integer"}, status_code=400)

    try:
        data = await asyncio.to_thread(_fetch_snapshot, after)
    except (OSError, HTTPException, json.JSONDecodeError, ValueError) as exc:
        logger.exception("Gateway dashboard snapshot request failed")
        return JSONResponse(
            {"error": f"gateway snapshot unavailable: {exc}"},
            status_code=502,
            headers={"Cache-Control": "no-store"},
        )
    return JSONResponse(data, headers={"Cache-Control": "no-store"})


async def trigger_action(request: Request) -> JSONResponse:
    if request.headers.get("origin") not in _ALLOWED_ORIGINS:
        return JSONResponse({"error": "invalid Origin"}, status_code=403)

    action_name = request.path_params["action_name"]
    action = _ACTIONS.get(action_name)
    if action is None:
        return JSONResponse({"error": "unknown demo action"}, status_code=404)

    tool_name, arguments = action

    # Serialize demo calls so the UI timeline is easier to follow.
    async with _ACTION_LOCK, Client(_MCP_URL) as client:
        result = await client.call_tool(tool_name, arguments)

    payload = result.structured_content or {}
    status = payload.get("status")
    if not isinstance(status, str):
        status = "error" if result.is_error else "completed"

    response: dict[str, Any] = {
        "action": action_name,
        "tool": tool_name,
        "status": status,
    }

    labels = payload.get("labels")
    if isinstance(labels, list) and all(isinstance(label, str) for label in labels):
        response["labels"] = labels

    approval_id = payload.get("approval_id")
    if isinstance(approval_id, str):
        response["approval_id"] = approval_id

    return JSONResponse(response, headers={"Cache-Control": "no-store"})


async def local_host_guard(request: Request, call_next: Any) -> Any:
    host = request.headers.get("host", "").lower()
    if host not in _ALLOWED_HOSTS:
        return JSONResponse({"error": "invalid Host"}, status_code=421)
    return await call_next(request)


app = Starlette(
    routes=[
        Route("/", dashboard, methods=["GET"]),
        Route("/api/snapshot", snapshot, methods=["GET"]),
        Route("/api/actions/{action_name}", trigger_action, methods=["POST"]),
    ],
    middleware=[Middleware(BaseHTTPMiddleware, dispatch=local_host_guard)],
)


def main() -> None:
    uvicorn.run(
        app,
        host=os.environ.get("DASHBOARD_HOST", "127.0.0.1"),
        port=int(os.environ.get("DASHBOARD_PORT", "8080")),
        log_level="info",
    )


if __name__ == "__main__":
    main()
