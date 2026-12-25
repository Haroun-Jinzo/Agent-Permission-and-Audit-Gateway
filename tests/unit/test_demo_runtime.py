from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from demo.bootstrap import initialize_demo
from demo.fake_mail.server import FakeMailServer
from mcp import Client

from gateway.main import build_runtime


@pytest.mark.integration
def test_demo_runtime_runs_allow_and_approval_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    state_db = tmp_path / "gateway" / "gateway.sqlite3"
    demo_db = tmp_path / "demo" / "demo.sqlite3"
    agent_token = tmp_path / "agent-secrets" / "agent-token"
    mail_token_file = tmp_path / "tool-secrets" / "fake-mail-token"
    approver_tokens = tmp_path / "approver-secrets" / "tokens.json"
    initialize_demo(
        state_db_path=state_db,
        demo_db_path=demo_db,
        agent_token_path=agent_token,
        fake_mail_token_path=mail_token_file,
        approver_tokens_path=approver_tokens,
    )
    mail_token = mail_token_file.read_text(encoding="utf-8").strip()

    with FakeMailServer() as fake_mail:
        environment = {
            "GATEWAY_DB_PATH": str(state_db),
            "GATEWAY_TOKEN_FILE": str(agent_token),
            "GATEWAY_FAKE_EMAIL_TOKEN_FILE": str(mail_token_file),
            "GATEWAY_POLICY_PATH": str(repo_root / "demo" / "policy.yaml"),
            "GATEWAY_MANIFESTS_PATH": str(repo_root / "demo" / "manifests.yaml"),
            "GATEWAY_FILES_ROOT": str(repo_root / "demo" / "seed_files"),
            "GATEWAY_TEST_DB_PATH": str(demo_db),
            "GATEWAY_EMAIL_ENDPOINT": fake_mail.endpoint_url,
            "GATEWAY_ENV": "test",
        }
        for key, value in environment.items():
            monkeypatch.setenv(key, value)

        _, front_end = build_runtime()

        async def exercise_client() -> tuple[dict[str, Any], ...]:
            async with Client(front_end.server) as client:
                file_result = await client.call_tool(
                    "read_file",
                    {"path": "/data/shared/public/readme.txt"},
                )
                mail_result = await client.call_tool(
                    "send_email",
                    {
                        "to": ["demo@example.test"],
                        "subject": "Local integration",
                        "body": "Allowed internal delivery.",
                    },
                )
                approval_result = await client.call_tool(
                    "send_email",
                    {
                        "to": ["external@example.org"],
                        "subject": "Approval required",
                        "body": "This should not be sent yet.",
                    },
                )
            assert file_result.structured_content is not None
            assert mail_result.structured_content is not None
            assert approval_result.structured_content is not None
            return (
                file_result.structured_content,
                mail_result.structured_content,
                approval_result.structured_content,
            )

        file_result, mail_result, approval_result = asyncio.run(exercise_client())

    assert file_result["status"] == "completed"
    assert "synthetic public file" in file_result["data"]["content"]
    assert mail_result["status"] == "completed"
    assert approval_result["status"] == "approval_pending"
    assert len(fake_mail.messages) == 1
    assert fake_mail.messages[0]["authorization"] == f"Bearer {mail_token}"
