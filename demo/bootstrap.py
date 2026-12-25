from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import timedelta
from pathlib import Path

from gateway.identity.registry import TokenIssuer, format_timestamp, utc_now
from gateway.infra.repository import Repository, connect_database

_ADMIN_ID = "demo-admin"
_APPROVER_ID = "demo-approver"
_AGENT_ID = "demo-agent"
_TASK_ID = "demo-task"
_RUNTIME_UID = 10001


def _write_secret(path: Path, content: str, runtime_uid: int | None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    if path.exists():
        path.chmod(0o600)

    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.write("\n")

    path.chmod(0o400)
    if runtime_uid is not None:
        os.chown(path, runtime_uid, runtime_uid)
        os.chown(path.parent, runtime_uid, runtime_uid)


def _set_runtime_ownership(path: Path, runtime_uid: int | None, mode: int) -> None:
    if runtime_uid is None:
        return
    if path.exists():
        os.chown(path, runtime_uid, runtime_uid)
        path.chmod(mode)


def _seed_test_database(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.chmod(0o640)
    sql_dir = Path(__file__).resolve().parent / "test_db"
    with closing(sqlite3.connect(db_path)) as connection:
        connection.executescript((sql_dir / "schema.sql").read_text(encoding="utf-8"))
        connection.executescript((sql_dir / "seed.sql").read_text(encoding="utf-8"))


def initialize_demo(
    *,
    state_db_path: Path,
    demo_db_path: Path,
    agent_token_path: Path,
    fake_mail_token_path: Path,
    approver_tokens_path: Path,
    runtime_uid: int | None = None,
) -> None:
    state_db_path.parent.mkdir(parents=True, exist_ok=True)
    Repository(state_db_path)
    _seed_test_database(demo_db_path)

    now = utc_now()
    now_text = format_timestamp(now)
    task_expiry = format_timestamp(now + timedelta(days=3650))
    with closing(connect_database(state_db_path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            INSERT OR IGNORE INTO principals (
                principal_id, kind, name, status, created_at
            ) VALUES (?, 'admin', 'Demo Admin', 'active', ?)
            """,
            (_ADMIN_ID, now_text),
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO principals (
                principal_id, kind, name, status, created_at
            ) VALUES (?, 'approver', 'Demo Approver', 'active', ?)
            """,
            (_APPROVER_ID, now_text),
        )
        connection.execute(
            """
            INSERT INTO roles (
                role_id, name, description, rate_limit_per_min,
                max_concurrent, max_pending_approvals
            ) VALUES ('demo-support', 'support', 'Local demo role', 30, 3, 5)
            ON CONFLICT(role_id) DO UPDATE SET
                name = excluded.name,
                rate_limit_per_min = excluded.rate_limit_per_min,
                max_concurrent = excluded.max_concurrent,
                max_pending_approvals = excluded.max_pending_approvals
            """
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO agents (
                agent_id, name, role_id, status, secret_hash, secret_created_at,
                created_by, created_at
            ) VALUES (?, 'Demo Agent', 'demo-support', 'active', ?, ?, ?, ?)
            """,
            (
                _AGENT_ID,
                hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
                now_text,
                _ADMIN_ID,
                now_text,
            ),
        )
        connection.execute(
            "UPDATE agents SET role_id = 'demo-support', status = 'active' WHERE agent_id = ?",
            (_AGENT_ID,),
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO tasks (
                task_id, agent_id, status, started_by, created_at, expires_at
            ) VALUES (?, ?, 'open', ?, ?, ?)
            """,
            (_TASK_ID, _AGENT_ID, _ADMIN_ID, now_text, task_expiry),
        )
        connection.execute(
            "UPDATE tasks SET status = 'open', expires_at = ?, closed_at = NULL WHERE task_id = ?",
            (task_expiry, _TASK_ID),
        )
        connection.execute(
            "DELETE FROM agent_tokens WHERE agent_id = ? AND task_id = ?",
            (_AGENT_ID, _TASK_ID),
        )
        issued = TokenIssuer(lifetime_seconds=30 * 24 * 60 * 60).issue(
            connection,
            agent_id=_AGENT_ID,
            task_id=_TASK_ID,
        )
        connection.commit()

    if runtime_uid is not None:
        state_db_path.parent.chmod(0o770)
        demo_db_path.parent.chmod(0o750)
        os.chown(state_db_path.parent, runtime_uid, runtime_uid)
        os.chown(demo_db_path.parent, runtime_uid, runtime_uid)
        for database_file in (
            state_db_path,
            Path(f"{state_db_path}-wal"),
            Path(f"{state_db_path}-shm"),
        ):
            _set_runtime_ownership(database_file, runtime_uid, 0o660)
        _set_runtime_ownership(demo_db_path, runtime_uid, 0o440)

    _write_secret(agent_token_path, issued.token, runtime_uid)
    _write_secret(fake_mail_token_path, secrets.token_urlsafe(32), runtime_uid)
    approver_token = secrets.token_urlsafe(32)
    _write_secret(
        approver_tokens_path,
        json.dumps({_APPROVER_ID: approver_token}),
        runtime_uid,
    )


def main() -> None:
    runtime_uid_text = os.environ.get("DEMO_RUNTIME_UID", str(_RUNTIME_UID))
    initialize_demo(
        state_db_path=Path(os.environ.get("GATEWAY_DB_PATH", "/var/lib/gateway/gateway.sqlite3")),
        demo_db_path=Path(
            os.environ.get("GATEWAY_TEST_DB_PATH", "/var/lib/demo-test/demo.sqlite3")
        ),
        agent_token_path=Path(
            os.environ.get("DEMO_AGENT_TOKEN_PATH", "/run/agent-secrets/agent-token")
        ),
        fake_mail_token_path=Path(
            os.environ.get("DEMO_FAKE_MAIL_TOKEN_PATH", "/run/tool-secrets/fake-mail-token")
        ),
        approver_tokens_path=Path(
            os.environ.get(
                "DEMO_APPROVER_TOKENS_PATH",
                "/run/approver-secrets/approver-tokens.json",
            )
        ),
        runtime_uid=int(runtime_uid_text),
    )


if __name__ == "__main__":
    main()
