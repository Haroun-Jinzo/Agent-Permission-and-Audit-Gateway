from __future__ import annotations

import asyncio
import json
import os
import socket

from mcp import Client


def _assert_unreachable(host: str, port: int) -> None:
    try:
        connection = socket.create_connection((host, port), timeout=1)
    except OSError:
        print(f"blocked: {host}:{port} is not on the agent network")
        return

    connection.close()
    raise RuntimeError(f"agent unexpectedly reached {host}:{port}")


async def _run_demo() -> None:
    _assert_unreachable("fake-mail", 8081)
    _assert_unreachable("admin-api", 8080)

    server_url = os.environ.get("GATEWAY_MCP_URL", "http://gateway:8000/mcp")
    async with Client(server_url) as client:
        tools = await client.list_tools()
        names = {tool.name for tool in tools.tools}
        if not {"read_file", "db_query", "send_email"} <= names:
            raise RuntimeError(f"gateway returned an incomplete tool list: {sorted(names)}")

        file_result = await client.call_tool(
            "read_file",
            {"path": "/data/shared/public/readme.txt"},
        )
        if file_result.is_error:
            raise RuntimeError(f"read_file failed: {file_result.content}")

        db_result = await client.call_tool(
            "db_query",
            {
                "sql": "SELECT month, revenue_cents FROM sales_summary ORDER BY month",
                "max_rows": 10,
            },
        )
        if db_result.is_error:
            raise RuntimeError(f"db_query failed: {db_result.content}")

        mail_result = await client.call_tool(
            "send_email",
            {
                "to": ["demo@example.test"],
                "subject": "Compose demo",
                "body": "This message is handled by the isolated fake mail service.",
            },
        )
        if mail_result.is_error:
            raise RuntimeError(f"send_email failed: {mail_result.content}")

        print(
            json.dumps(
                {
                    "tools": sorted(names),
                    "file": file_result.structured_content,
                    "database": db_result.structured_content,
                    "email": mail_result.structured_content,
                },
                ensure_ascii=False,
                default=str,
            )
        )


def main() -> None:
    asyncio.run(_run_demo())


if __name__ == "__main__":
    main()
