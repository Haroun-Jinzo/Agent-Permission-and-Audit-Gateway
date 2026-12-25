from __future__ import annotations

import os
from pathlib import Path
from stat import S_IMODE

import pytest
from demo.bootstrap import initialize_demo

from gateway.ingress.authenticator import AuthenticationError, Authenticator


def test_demo_bootstrap_is_repeatable_and_rotates_runtime_token(
    tmp_path: Path,
) -> None:
    state_db = tmp_path / "state" / "gateway.sqlite3"
    demo_db = tmp_path / "demo" / "demo.sqlite3"
    agent_token_path = tmp_path / "agent-secrets" / "agent-token"
    mail_token_path = tmp_path / "tool-secrets" / "fake-mail-token"
    approver_tokens_path = tmp_path / "approver-secrets" / "tokens.json"
    paths = {
        "state_db_path": state_db,
        "demo_db_path": demo_db,
        "agent_token_path": agent_token_path,
        "fake_mail_token_path": mail_token_path,
        "approver_tokens_path": approver_tokens_path,
        "runtime_uid": os.getuid(),
    }

    initialize_demo(**paths)
    first_token = agent_token_path.read_text(encoding="utf-8").strip()
    authenticated = Authenticator(state_db).authenticate(
        token=first_token,
        task_id="demo-task",
    )
    assert authenticated.agent_id == "demo-agent"

    initialize_demo(**paths)
    second_token = agent_token_path.read_text(encoding="utf-8").strip()
    assert second_token != first_token
    assert (
        Authenticator(state_db)
        .authenticate(
            token=second_token,
            task_id="demo-task",
        )
        .agent_id
        == "demo-agent"
    )
    with pytest.raises(AuthenticationError):
        Authenticator(state_db).authenticate(
            token=first_token,
            task_id="demo-task",
        )

    assert mail_token_path.read_text(encoding="utf-8").strip()
    assert '"demo-approver"' in approver_tokens_path.read_text(encoding="utf-8")
    assert state_db.stat().st_uid == os.getuid()
    assert S_IMODE(state_db.stat().st_mode) == 0o660
    assert S_IMODE(state_db.parent.stat().st_mode) == 0o770
    assert demo_db.stat().st_uid == os.getuid()
    assert S_IMODE(demo_db.stat().st_mode) == 0o440
