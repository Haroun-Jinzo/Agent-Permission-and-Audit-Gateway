from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.decision.approvals import (
    ApprovalAuthorizationError,
    ApprovalConflict,
    ApprovalDecision,
    ApprovalLimitExceeded,
    ApprovalSignatureError,
    ApprovalStatus,
    ApprovalManager,
    approval_signature_message,
)
from gateway.decision.models import ToolCall
from gateway.identity.registry import (
    IdentityError,
    OperatorProof,
    format_timestamp,
    operator_message,
)
from gateway.identity.trust_store import TrustStore, TrustStoreError
from gateway.infra.repository import connect_database


T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@dataclass
class ApprovalEnv:
    db_path: Path
    manager: ApprovalManager
    clock: list[datetime]
    approver_private_key: Ed25519PrivateKey
    admin_private_key: Ed25519PrivateKey


def _public_key_hex(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw.hex()


@pytest.fixture
def approval_env(tmp_path: Path) -> ApprovalEnv:
    db_path = tmp_path / "approvals.sqlite"
    migrations_dir = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "gateway"
        / "infra"
        / "db"
        / "migrations"
    )

    migration_files = sorted(migrations_dir.glob("*.sql"))
    assert migration_files, "project SQL migrations should exist"

    with connect_database(db_path) as connection:
        for migration in migration_files:
            connection.executescript(migration.read_text(encoding="utf-8"))

        now_text = format_timestamp(T0)
        admin_private_key = Ed25519PrivateKey.generate()
        approver_private_key = Ed25519PrivateKey.generate()

        connection.execute(
            """
            INSERT INTO principals (principal_id, kind, name, status, created_at)
            VALUES ('admin-1', 'admin', 'Test Admin', 'active', ?)
            """,
            (now_text,),
        )
        connection.execute(
            """
            INSERT INTO principals (principal_id, kind, name, status, created_at)
            VALUES ('approver-1', 'approver', 'Test Approver', 'active', ?)
            """,
            (now_text,),
        )

        connection.execute(
            """
            INSERT INTO principal_keys (
                key_id, principal_id, purpose, algorithm, public_key, status,
                valid_from, valid_until, registered_by, registered_at, revoked_at
            ) VALUES (
                'admin-key', 'admin-1', 'admin_auth', 'ed25519', ?,
                'active', ?, NULL, 'admin-1', ?, NULL
            )
            """,
            (_public_key_hex(admin_private_key), now_text, now_text),
        )
        connection.execute(
            """
            INSERT INTO principal_keys (
                key_id, principal_id, purpose, algorithm, public_key, status,
                valid_from, valid_until, registered_by, registered_at, revoked_at
            ) VALUES (
                'approver-key', 'approver-1', 'approval_signing', 'ed25519', ?,
                'active', ?, NULL, 'admin-1', ?, NULL
            )
            """,
            (_public_key_hex(approver_private_key), now_text, now_text),
        )

        connection.execute(
            """
            INSERT INTO roles (
                role_id, name, rate_limit_per_min, max_concurrent,
                max_pending_approvals
            ) VALUES ('role-1', 'analyst', 60, 2, 4)
            """
        )

        for agent_id in ("agent-1", "agent-2"):
            connection.execute(
                """
                INSERT INTO agents (
                    agent_id, name, role_id, status, secret_hash,
                    secret_created_at, created_by, created_at
                ) VALUES (?, ?, 'role-1', 'active', ?, ?, 'admin-1', ?)
                """,
                (
                    agent_id,
                    f"Test {agent_id}",
                    "0" * 64,
                    now_text,
                    now_text,
                ),
            )
            connection.execute(
                """
                INSERT INTO tasks (
                    task_id, agent_id, status, started_by, created_at, expires_at
                ) VALUES (?, ?, 'open', 'admin-1', ?, ?)
                """,
                (
                    f"task-{agent_id}",
                    agent_id,
                    now_text,
                    format_timestamp(T0 + timedelta(days=1)),
                ),
            )

    clock = [T0]
    manager = ApprovalManager(
        db_path,
        trust_store=TrustStore(),
        clock=lambda: clock[0],
    )
    return ApprovalEnv(
        db_path=db_path,
        manager=manager,
        clock=clock,
        approver_private_key=approver_private_key,
        admin_private_key=admin_private_key,
    )


def make_call(
    agent_id: str = "agent-1",
    *,
    suffix: str = "one",
) -> ToolCall:
    return ToolCall(
        agent_id=agent_id,
        task_id=f"task-{agent_id}",
        tool="send_email",
        arguments={"to": f"{suffix}@example.test", "body": "Hello"},
    )


def sign_decision(
    env: ApprovalEnv,
    *,
    approval_id: str,
    call_hash: str,
    decision: ApprovalDecision,
) -> bytes:
    message = approval_signature_message(
        approval_id=approval_id,
        approver_id="approver-1",
        call_hash=call_hash,
        decision=decision,
    )
    return env.approver_private_key.sign(message)


def make_admin_proof(
    env: ApprovalEnv,
    *,
    action: str,
    parameters: dict[str, str],
) -> OperatorProof:
    issued_at = format_timestamp(env.clock[0])
    nonce = str(uuid.uuid4())
    signature = env.admin_private_key.sign(
        operator_message(
            action=action,
            parameters=parameters,
            issued_at=issued_at,
            nonce=nonce,
        )
    )
    return OperatorProof(
        key_id="admin-key",
        issued_at=issued_at,
        nonce=nonce,
        signature=signature.hex(),
    )


def test_create_pending_persists_call_and_deadline(
    approval_env: ApprovalEnv,
) -> None:
    call = make_call()
    approval = approval_env.manager.create_pending(
        call,
        "Send a test email",
        risk="high",
    )

    assert approval.status is ApprovalStatus.PENDING
    assert approval.agent_id == call.agent_id
    assert approval.task_id == call.task_id
    assert approval.call_hash == call.call_hash
    assert approval.tool == call.tool
    assert approval.summary == "Send a test email"
    assert approval.created_at == T0
    assert approval.decision_deadline == T0 + timedelta(minutes=30)


def test_create_pending_rejects_duplicate_open_approval(
    approval_env: ApprovalEnv,
) -> None:
    call = make_call()
    approval_env.manager.create_pending(call, "First request", risk="high")

    with pytest.raises(ApprovalConflict):
        approval_env.manager.create_pending(call, "Duplicate request", risk="high")


def test_create_pending_checks_task_agent_ownership(
    approval_env: ApprovalEnv,
) -> None:
    mismatched_call = ToolCall(
        agent_id="agent-2",
        task_id="task-agent-1",
        tool="send_email",
        arguments={"to": "person@example.test", "body": "Hello"},
    )

    with pytest.raises(ApprovalAuthorizationError):
        approval_env.manager.create_pending(
            mismatched_call,
            "Mismatched task",
            risk="high",
        )


def test_create_pending_enforces_database_pending_cap(
    approval_env: ApprovalEnv,
) -> None:
    with connect_database(approval_env.db_path) as connection:
        connection.execute(
            "UPDATE agents SET max_pending_approvals = 1 WHERE agent_id = ?",
            ("agent-1",),
        )

    approval_env.manager.create_pending(
        make_call(suffix="first"),
        "First request",
        risk="high",
    )

    with pytest.raises(ApprovalLimitExceeded):
        approval_env.manager.create_pending(
            make_call(suffix="second"),
            "Second request",
            risk="high",
        )


def test_list_pending_requires_active_approver_and_returns_pending(
    approval_env: ApprovalEnv,
) -> None:
    created = approval_env.manager.create_pending(
        make_call(),
        "Send a test email",
        risk="high",
    )

    pending = approval_env.manager.list_pending("approver-1")
    assert [approval.approval_id for approval in pending] == [created.approval_id]

    with pytest.raises(ApprovalAuthorizationError):
        approval_env.manager.list_pending("agent-1")


def test_submit_decision_verifies_signature_and_uses_stored_values(
    approval_env: ApprovalEnv,
) -> None:
    created = approval_env.manager.create_pending(
        make_call(),
        "Send a test email",
        risk="high",
    )

    invalid_signature = bytes(64)
    with pytest.raises(ApprovalSignatureError):
        approval_env.manager.submit_decision(
            created.approval_id,
            "approver-1",
            "approver-key",
            ApprovalDecision.APPROVE,
            invalid_signature,
        )

    # The failed signature attempt must not have changed the pending row.
    assert approval_env.manager.get(created.approval_id).status is ApprovalStatus.PENDING

    signature = sign_decision(
        approval_env,
        approval_id=created.approval_id,
        call_hash=created.call_hash,
        decision=ApprovalDecision.APPROVE,
    )
    approved = approval_env.manager.submit_decision(
        created.approval_id,
        "approver-1",
        "approver-key",
        ApprovalDecision.APPROVE,
        signature,
    )

    assert approved.status is ApprovalStatus.APPROVED
    assert approved.approver_id == "approver-1"
    assert approved.decision_key_id == "approver-key"
    assert approved.signature == signature
    assert approved.use_deadline == T0 + timedelta(minutes=10)


def test_decision_signature_for_wrong_call_hash_is_rejected(
    approval_env: ApprovalEnv,
) -> None:
    created = approval_env.manager.create_pending(
        make_call(),
        "Send a test email",
        risk="high",
    )
    wrong_signature = sign_decision(
        approval_env,
        approval_id=created.approval_id,
        call_hash="f" * 64,
        decision=ApprovalDecision.APPROVE,
    )

    with pytest.raises(ApprovalSignatureError):
        approval_env.manager.submit_decision(
            created.approval_id,
            "approver-1",
            "approver-key",
            ApprovalDecision.APPROVE,
            wrong_signature,
        )


def test_submit_reject_decision_sets_rejected_state(
    approval_env: ApprovalEnv,
) -> None:
    created = approval_env.manager.create_pending(
        make_call(),
        "Reject this request",
        risk="high",
    )
    signature = sign_decision(
        approval_env,
        approval_id=created.approval_id,
        call_hash=created.call_hash,
        decision=ApprovalDecision.REJECT,
    )

    rejected = approval_env.manager.submit_decision(
        created.approval_id,
        "approver-1",
        "approver-key",
        ApprovalDecision.REJECT,
        signature,
    )

    assert rejected.status is ApprovalStatus.REJECTED
    assert rejected.use_deadline is None


def test_decision_at_deadline_expires_instead_of_approving(
    approval_env: ApprovalEnv,
) -> None:
    created = approval_env.manager.create_pending(
        make_call(),
        "Deadline test",
        risk="high",
    )
    approval_env.clock[0] = created.decision_deadline
    signature = sign_decision(
        approval_env,
        approval_id=created.approval_id,
        call_hash=created.call_hash,
        decision=ApprovalDecision.APPROVE,
    )

    with pytest.raises(ApprovalConflict):
        approval_env.manager.submit_decision(
            created.approval_id,
            "approver-1",
            "approver-key",
            ApprovalDecision.APPROVE,
            signature,
        )
        
    assert approval_env.manager.get(created.approval_id).status is ApprovalStatus.EXPIRED


def test_consume_requires_matching_agent_hash_and_is_single_use(
    approval_env: ApprovalEnv,
) -> None:
    created = approval_env.manager.create_pending(
        make_call(),
        "Consume test",
        risk="high",
    )
    signature = sign_decision(
        approval_env,
        approval_id=created.approval_id,
        call_hash=created.call_hash,
        decision=ApprovalDecision.APPROVE,
    )
    approval_env.manager.submit_decision(
        created.approval_id,
        "approver-1",
        "approver-key",
        ApprovalDecision.APPROVE,
        signature,
    )

    assert not approval_env.manager.consume(
        created.approval_id,
        "agent-2",
        created.call_hash,
    )
    assert not approval_env.manager.consume(
        created.approval_id,
        "agent-1",
        "f" * 64,
    )
    assert approval_env.manager.consume(
        created.approval_id,
        "agent-1",
        created.call_hash,
    )
    assert not approval_env.manager.consume(
        created.approval_id,
        "agent-1",
        created.call_hash,
    )
    assert approval_env.manager.get(created.approval_id).status is ApprovalStatus.CONSUMED


def test_expire_due_expires_pending_and_approved(
    approval_env: ApprovalEnv,
) -> None:
    pending = approval_env.manager.create_pending(
        make_call(suffix="pending"),
        "Pending expiry",
        risk="high",
    )

    approved_pending = approval_env.manager.create_pending(
        make_call(suffix="approved"),
        "Approved expiry",
        risk="high",
    )
    signature = sign_decision(
        approval_env,
        approval_id=approved_pending.approval_id,
        call_hash=approved_pending.call_hash,
        decision=ApprovalDecision.APPROVE,
    )
    approved = approval_env.manager.submit_decision(
        approved_pending.approval_id,
        "approver-1",
        "approver-key",
        ApprovalDecision.APPROVE,
        signature,
    )

    approval_env.clock[0] = pending.decision_deadline
    assert approval_env.manager.expire_due() == 2
    assert approval_env.manager.get(pending.approval_id).status is ApprovalStatus.EXPIRED
    assert approval_env.manager.get(approved.approval_id).status is ApprovalStatus.EXPIRED


def test_cancel_requires_valid_admin_proof_and_records_cancellation(
    approval_env: ApprovalEnv,
) -> None:
    created = approval_env.manager.create_pending(
        make_call(),
        "Cancellation test",
        risk="high",
    )
    reason = "Operator cancelled request"
    proof = make_admin_proof(
        approval_env,
        action="approval.cancel",
        parameters={
            "approval_id": created.approval_id,
            "reason": reason,
        },
    )

    cancelled = approval_env.manager.cancel(created.approval_id, reason, proof)

    assert cancelled.status is ApprovalStatus.CANCELLED
    assert cancelled.cancelled_reason == reason
    assert cancelled.cancelled_by == "admin-1"


def test_cancel_rejects_invalid_admin_proof(
    approval_env: ApprovalEnv,
) -> None:
    created = approval_env.manager.create_pending(
        make_call(),
        "Invalid cancellation proof",
        risk="high",
    )
    proof = make_admin_proof(
        approval_env,
        action="approval.cancel",
        parameters={
            "approval_id": created.approval_id,
            "reason": "Cancel it",
        },
    )
    invalid_proof = OperatorProof(
        key_id=proof.key_id,
        issued_at=proof.issued_at,
        nonce=proof.nonce,
        signature="00" * 64,
    )

    with pytest.raises(IdentityError):
        approval_env.manager.cancel(
            created.approval_id,
            "Cancel it",
            invalid_proof,
        )

    assert approval_env.manager.get(created.approval_id).status is ApprovalStatus.PENDING


def test_trust_store_rejects_unknown_signing_key(
    approval_env: ApprovalEnv,
) -> None:
    with connect_database(approval_env.db_path) as connection:
        with pytest.raises(TrustStoreError):
            TrustStore().public_key(
                connection,
                approver_id="approver-1",
                key_id="unknown-key",
                at=T0,
            )