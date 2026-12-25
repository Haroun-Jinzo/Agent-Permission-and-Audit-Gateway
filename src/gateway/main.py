from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

import uvicorn
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from gateway.app import build_ingress_service
from gateway.dashboard_snapshot import read_snapshot
from gateway.decision.policy_engine import PolicyEngine
from gateway.execution.adapters.database_adapter import DatabaseAdapter
from gateway.execution.adapters.email_adapter import EmailAdapter
from gateway.execution.adapters.file_adapter import FilesAdapter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker, CredentialProvider
from gateway.infra.loader import load_config
from gateway.infra.repository import Repository
from gateway.ingress.mcp_front_end import GatewayMcpFrontEnd
from gateway.settings import Settings


def _dashboard_snapshot_route(db_path: Path) -> Route:
    async def endpoint(request: Request) -> JSONResponse:
        try:
            after = int(request.query_params.get("after", "0"))
        except ValueError:
            return JSONResponse(
                {"error": "after must be a non-negative integer"},
                status_code=400,
            )
        if after < 0:
            return JSONResponse(
                {"error": "after must be a non-negative integer"},
                status_code=400,
            )

        snapshot = read_snapshot(
            db_path,
            chain_id=os.environ.get("GATEWAY_AGENT_ID", "demo-agent"),
            task_id=os.environ.get("GATEWAY_TASK_ID", "demo-task"),
            after=after,
        )
        return JSONResponse(snapshot, headers={"Cache-Control": "no-store"})

    return Route("/demo/dashboard/snapshot", endpoint, methods=["GET"])


class _DemoCredentialProvider(CredentialProvider):
    def __init__(self, email_token: str) -> None:
        self._email_token = email_token

    def credential_for(self, role: str, tool: str) -> str | None:
        if role == "support" and tool == "send_email":
            return self._email_token
        return None


def _read_secret(name: str, file_name: str) -> str:
    file_path = os.environ.get(file_name)
    secret = Path(file_path).read_text(encoding="utf-8").strip() if file_path else ""
    secret = secret or os.environ.get(name, "")
    if not secret:
        raise ValueError(f"{file_name} or {name} must be configured")
    return secret


def build_runtime() -> tuple[Settings, GatewayMcpFrontEnd]:
    settings = Settings.from_env()
    Repository(settings.db_path)

    config = load_config(
        os.environ.get("GATEWAY_POLICY_PATH", "demo/policy.yaml"),
        os.environ.get("GATEWAY_MANIFESTS_PATH", "demo/manifests.yaml"),
    )
    policy_engine = PolicyEngine(
        config.policy.document,
        config.policy.policy_version,
    )

    registry = AdapterRegistry()
    registry.register(FilesAdapter(os.environ.get("GATEWAY_FILES_ROOT", "/data/shared")))
    registry.register(
        DatabaseAdapter(
            os.environ.get(
                "GATEWAY_TEST_DB_PATH",
                "/var/lib/demo-test/demo.sqlite3",
            ),
            {"sales_summary", "product_catalog"},
        )
    )
    registry.register(
        EmailAdapter(
            os.environ.get(
                "GATEWAY_EMAIL_ENDPOINT",
                "http://fake-mail:8081/send",
            )
        )
    )

    registered_tools = {adapter.manifest().tool: adapter for adapter in registry.list_adapters()}
    if set(registered_tools) != set(config.manifests):
        raise ValueError("configured manifests do not match the registered adapters")
    for tool, adapter in registered_tools.items():
        if config.manifests[tool].document["argument_schema"] != adapter.manifest().argument_schema:
            raise ValueError(f"{tool}: configured schema does not match its adapter")

    email_token = _read_secret(
        "GATEWAY_FAKE_EMAIL_TOKEN",
        "GATEWAY_FAKE_EMAIL_TOKEN_FILE",
    )
    credential_broker = CredentialBroker(
        _DemoCredentialProvider(email_token),
        credential_required_tools={"send_email"},
    )
    ingress = build_ingress_service(
        db_path=settings.db_path,
        policy_engine=policy_engine,
        registry=registry,
        credential_broker=credential_broker,
    )

    frontend = GatewayMcpFrontEnd(
        ingress=ingress,
        registry=registry,
        agent_id=os.environ.get("GATEWAY_AGENT_ID", "demo-agent"),
        task_id=os.environ.get("GATEWAY_TASK_ID", "demo-task"),
        token=_read_secret("GATEWAY_TOKEN", "GATEWAY_TOKEN_FILE"),
    )
    return settings, frontend


def main() -> int:
    try:
        settings, frontend = build_runtime()
        uvicorn.run(
            frontend.streamable_http_app(
                custom_routes=[_dashboard_snapshot_route(settings.db_path)]
            ),
            host=os.environ.get("GATEWAY_MCP_HOST", "127.0.0.1"),
            port=int(os.environ.get("GATEWAY_MCP_PORT", "8000")),
            log_level=settings.log_level.lower(),
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f"gateway: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
