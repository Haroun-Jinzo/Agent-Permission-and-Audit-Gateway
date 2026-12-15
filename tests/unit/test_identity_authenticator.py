from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.identity.registry import (
    AgentRegistry,
    IdentityError,
    OperatorProof,
    format_timestamp,
    operator_message,
)
from gateway.infra.repository import connect_database
from gateway.ingress.authenticator import (
    AuthenticationError,
    Authenticator,
)
from gateway.ingress.rate_limiter import AgentLimits


@pytest.fixture
def identity_db(tmp_path: Path) -> tuple[Path, Ed25519PrivateKey, str]:
    db_path = tmp_path / "identity.sqlite"
    migrations_dir = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "gateway"
        / "infra"
        / "db"
        / "migrations"
    )

    initial_migration = migrations_dir / "001_initial.sql"
    token_migration = next(migrations_dir.glob("002_*.sql"))
    private_key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    now_text = format_timestamp(now)
    principal_id = "operator-test"
    key_id = "operator-key-test"

    with connect_database(db_path) as connection:
        connection.executescript(initial_migration.read_text(encoding="utf-8"))
        connection.executescript(token_migration.read_text(encoding="utf-8"))

        connection.execute(
            """
            INSERT INTO principals (principal_id, kind, name, status, created_at)
            VALUES (?, 'admin', ?, 'active', ?)
            """,
            (principal_id, "Test operator", now_text),
        )
        connection.execute(
            """
            INSERT INTO principal_keys (
                key_id, principal_id, purpose, algorithm, public_key, status,
                valid_from, valid_until, registered_by, registered_at, revoked_at
            ) VALUES (?, ?, 'admin_auth', 'ed25519', ?, 'active', ?, NULL, ?, ?, NULL)
            """,
            (
                key_id,
                principal_id,
                private_key.public_key().public_bytes_raw().hex(),
                now_text,
                principal_id,
                now_text,
            ),
        )
        connection.execute(
            """
            INSERT INTO roles (
                role_id, name, rate_limit_per_min, max_concurrent,
                max_pending_approvals
            ) VALUES ('analyst-role', 'analyst', 60, 2, 5)
            """
        )

    return db_path, private_key, key_id


def make_proof(
    private_key: Ed25519PrivateKey,
    key_id: str,
    *,
    action: str,
    parameters: dict[str, str],
    nonce: str | None = None,
    issued_at: datetime | None = None,
) -> OperatorProof:
    timestamp = format_timestamp(issued_at or datetime.now(timezone.utc))
    proof_nonce = nonce or str(uuid.uuid4())
    signature = private_key.sign(
        operator_message(
            action=action,
            parameters=parameters,
            issued_at=timestamp,
            nonce=proof_nonce,
        )
    ).hex()
    return OperatorProof(
        key_id=key_id,
        issued_at=timestamp,
        nonce=proof_nonce,
        signature=signature,
    )


def register_test_agent(
    db_path: Path,
    private_key: Ed25519PrivateKey,
    key_id: str,
):
    proof = make_proof(
        private_key,
        key_id,
        action="agent.register",
        parameters={"name": "test-agent", "role_id": "analyst-role"},
    )
    return AgentRegistry(db_path).register_agent(
        name="test-agent",
        role_id="analyst-role",
        proof=proof,
    )


def test_registration_returns_secret_but_stores_only_hash(
    identity_db: tuple[Path, Ed25519PrivateKey, str],
) -> None:
    db_path, private_key, key_id = identity_db
    registered = register_test_agent(db_path, private_key, key_id)

    assert registered.secret
    with connect_database(db_path) as connection:
        row = connection.execute(
            "SELECT secret_hash FROM agents WHERE agent_id = ?",
            (registered.agent_id,),
        ).fetchone()

    assert row is not None
    assert row["secret_hash"] == hashlib.sha256(
        registered.secret.encode("utf-8")
    ).hexdigest()
    assert row["secret_hash"] != registered.secret


def test_agent_secret_verifies_and_bad_secret_is_rejected(
    identity_db: tuple[Path, Ed25519PrivateKey, str],
) -> None:
    db_path, private_key, key_id = identity_db
    registered = register_test_agent(db_path, private_key, key_id)

    assert AgentRegistry(db_path).verify_agent_secret(
        registered.agent_id,
        registered.secret,
    ) == (registered.agent_id, registered.role_id)

    with pytest.raises(IdentityError):
        AgentRegistry(db_path).verify_agent_secret(
            registered.agent_id,
            "not-the-agent-secret",
        )


def test_operator_proof_cannot_be_replayed(
    identity_db: tuple[Path, Ed25519PrivateKey, str],
) -> None:
    db_path, private_key, key_id = identity_db
    proof = make_proof(
        private_key,
        key_id,
        action="agent.register",
        parameters={"name": "first-agent", "role_id": "analyst-role"},
    )
    registry = AgentRegistry(db_path)

    registry.register_agent(
        name="first-agent",
        role_id="analyst-role",
        proof=proof,
    )

    with pytest.raises(IdentityError):
        registry.register_agent(
            name="second-agent",
            role_id="analyst-role",
            proof=proof,
        )


def test_operator_starts_task_and_token_is_bound_to_it(
    identity_db: tuple[Path, Ed25519PrivateKey, str],
) -> None:
    db_path, private_key, key_id = identity_db
    registered = register_test_agent(db_path, private_key, key_id)
    task_id = str(uuid.uuid4())
    expiry = datetime.now(timezone.utc) + timedelta(hours=2)
    parameters = {
        "agent_id": registered.agent_id,
        "task_id": task_id,
        "expires_at": format_timestamp(expiry),
    }
    proof = make_proof(
        private_key,
        key_id,
        action="task.start",
        parameters=parameters,
    )

    issued = Authenticator(db_path).start_task(
        task_id=task_id,
        agent_id=registered.agent_id,
        expires_at=expiry,
        proof=proof,
    )

    authenticated = Authenticator(db_path).authenticate(
        token=issued.token,
        task_id=task_id,
    )
    assert authenticated.agent_id == registered.agent_id
    assert authenticated.task_id == task_id
    assert authenticated.role_id == registered.role_id
    assert authenticated.role_name == "analyst"
    assert authenticated.expires_at == datetime.fromisoformat(
        issued.expires_at.replace("Z", "+00:00")
    )
    assert authenticated.limits == AgentLimits(
        rate_limit_per_min=60,
        max_concurrent=2,
        max_pending_approvals=5,
    )

    with pytest.raises(AuthenticationError):
        Authenticator(db_path).authenticate(
            token=issued.token,
            task_id="different-task",
        )


def test_authenticated_context_uses_agent_limit_overrides(
    identity_db: tuple[Path, Ed25519PrivateKey, str],
) -> None:
    db_path, private_key, key_id = identity_db
    registered = register_test_agent(db_path, private_key, key_id)
    task_id = str(uuid.uuid4())
    expiry = datetime.now(timezone.utc) + timedelta(hours=2)
    proof = make_proof(
        private_key,
        key_id,
        action="task.start",
        parameters={
            "agent_id": registered.agent_id,
            "task_id": task_id,
            "expires_at": format_timestamp(expiry),
        },
    )
    issued = Authenticator(db_path).start_task(
        task_id=task_id,
        agent_id=registered.agent_id,
        expires_at=expiry,
        proof=proof,
    )

    with connect_database(db_path) as connection:
        connection.execute(
            """
            UPDATE agents
            SET rate_limit_per_min = 12, max_pending_approvals = 0
            WHERE agent_id = ?
            """,
            (registered.agent_id,),
        )

    authenticated = Authenticator(db_path).authenticate(
        token=issued.token,
        task_id=task_id,
    )

    assert authenticated.limits == AgentLimits(
        rate_limit_per_min=12,
        max_concurrent=2,
        max_pending_approvals=0,
    )


def test_expired_token_is_rejected(
    identity_db: tuple[Path, Ed25519PrivateKey, str],
) -> None:
    db_path, private_key, key_id = identity_db
    registered = register_test_agent(db_path, private_key, key_id)
    task_id = str(uuid.uuid4())
    expiry = datetime.now(timezone.utc) + timedelta(hours=2)
    proof = make_proof(
        private_key,
        key_id,
        action="task.start",
        parameters={
            "agent_id": registered.agent_id,
            "task_id": task_id,
            "expires_at": format_timestamp(expiry),
        },
    )
    authenticator = Authenticator(db_path)
    issued = authenticator.start_task(
        task_id=task_id,
        agent_id=registered.agent_id,
        expires_at=expiry,
        proof=proof,
    )

    expired_time = datetime.fromisoformat(
        issued.expires_at.replace("Z", "+00:00")
    ) + timedelta(seconds=1)

    with pytest.raises(AuthenticationError):
        authenticator.authenticate(
            token=issued.token,
            task_id=task_id,
            now=expired_time,
        )


def test_closed_task_rejects_its_token(
    identity_db: tuple[Path, Ed25519PrivateKey, str],
) -> None:
    db_path, private_key, key_id = identity_db
    registered = register_test_agent(db_path, private_key, key_id)
    task_id = str(uuid.uuid4())
    expiry = datetime.now(timezone.utc) + timedelta(hours=2)
    start_proof = make_proof(
        private_key,
        key_id,
        action="task.start",
        parameters={
            "agent_id": registered.agent_id,
            "task_id": task_id,
            "expires_at": format_timestamp(expiry),
        },
    )
    authenticator = Authenticator(db_path)
    issued = authenticator.start_task(
        task_id=task_id,
        agent_id=registered.agent_id,
        expires_at=expiry,
        proof=start_proof,
    )

    close_proof = make_proof(
        private_key,
        key_id,
        action="task.close",
        parameters={"task_id": task_id},
    )
    authenticator.close_task(task_id, close_proof)

    with pytest.raises(AuthenticationError):
        authenticator.authenticate(token=issued.token, task_id=task_id)