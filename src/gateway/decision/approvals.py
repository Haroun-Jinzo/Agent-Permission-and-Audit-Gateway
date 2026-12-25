from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, cast

from gateway.canonical import canonical_json
from gateway.decision.models import ToolCall
from gateway.evidence.signing import Ed25519Signer
from gateway.identity.registry import (
    OperatorProof,
    format_timestamp,
    utc_now,
    verify_operator_proof,
)
from gateway.identity.trust_store import TrustStore
from gateway.infra.repository import connect_database


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"
    CANCELLED = "CANCELLED"


class ApprovalDecision(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


class ApprovalError(RuntimeError):
    """Base error for approval workflow failures."""


class ApprovalNotFound(ApprovalError):
    """Raised when an approval does not exist."""


class ApprovalConflict(ApprovalError):
    """Raised when an approval cannot make the requested transition."""


class ApprovalSignatureError(ApprovalError):
    """Raised when an approver signature is invalid."""


class ApprovalLimitExceeded(ApprovalError):
    """Raised when an agent has reached its open-approval limit."""


class ApprovalAuthorizationError(PermissionError):
    """Raised when a caller is not authorized to manage approvals."""


@dataclass(frozen=True, slots=True)
class Approval:
    approval_id: str
    agent_id: str
    task_id: str
    call_hash: str
    tool: str
    risk: str
    summary: str
    status: ApprovalStatus
    created_at: datetime
    decision_deadline: datetime
    canonical_call: str | None
    use_deadline: datetime | None
    decided_at: datetime | None
    approver_id: str | None
    decision_key_id: str | None
    signature: bytes | None
    consumed_at: datetime | None
    cancelled_reason: str | None
    cancelled_by: str | None

    @classmethod
    def from_row(cls, row: sqlite3.Row | dict[str, Any]) -> Approval:
        def parse_time(value: str | None) -> datetime | None:
            if value is None:
                return None
            return datetime.fromisoformat(value.replace("Z", "+00:00"))

        signature_text = row["signature"]
        signature = bytes.fromhex(str(signature_text)) if signature_text is not None else None

        return cls(
            approval_id=str(row["approval_id"]),
            agent_id=str(row["agent_id"]),
            task_id=str(row["task_id"]),
            call_hash=str(row["call_hash"]),
            tool=str(row["tool"]),
            risk=str(row["risk"]),
            summary=str(row["summary"]),
            status=ApprovalStatus(row["status"]),
            created_at=parse_time(row["created_at"])
            or datetime.fromisoformat("1970-01-01T00:00:00+00:00"),
            decision_deadline=parse_time(str(row["decision_deadline"]))
            or datetime.fromisoformat("1970-01-01T00:00:00+00:00"),
            canonical_call=row["canonical_call"],
            use_deadline=parse_time(row["use_deadline"]),
            decided_at=parse_time(row["decided_at"]),
            approver_id=row["decided_by"],
            decision_key_id=row["decision_key_id"],
            signature=signature,
            consumed_at=parse_time(row["consumed_at"]),
            cancelled_reason=row["cancelled_reason"],
            cancelled_by=row["cancelled_by"],
        )


def approval_signature_message(
    *,
    approval_id: str,
    approver_id: str,
    call_hash: str,
    decision: ApprovalDecision,
) -> bytes:
    """Construct the message that should be signed for an approval decision."""
    body = {
        "v": 1,
        "approval_id": approval_id,
        "approver_id": approver_id,
        "call_hash": call_hash,
        "decision": decision.value,
    }
    return b"gwapproval-v1\n" + canonical_json(body)


class ApprovalManager:
    """Manages the lifecycle of approval requests."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        trust_store: TrustStore | None = None,
        clock: Callable[[], datetime] = utc_now,
        decision_window: timedelta = timedelta(minutes=30),
        use_window: timedelta = timedelta(minutes=10),
    ) -> None:
        if decision_window <= timedelta(0):
            raise ValueError("decision_window must be positive")
        if use_window <= timedelta(0):
            raise ValueError("use_window must be positive")

        self._db_path = Path(db_path)
        self._trust_store = trust_store or TrustStore()
        self._clock = clock
        self._decision_window = decision_window
        self._use_window = use_window

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("clock must return a timezone-aware datetime")
        return now.astimezone(UTC)

    @staticmethod
    def _get_row(
        connection: sqlite3.Connection,
        approval_id: str,
    ) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM approvals WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
        if row is None:
            raise ApprovalNotFound("approval not found")
        return cast(sqlite3.Row, row)

    @staticmethod
    def _expire_due(
        connection: sqlite3.Connection,
        now_text: str,
    ) -> int:
        pending = connection.execute(
            """
            UPDATE approvals
            SET status = 'EXPIRED'
            WHERE status = 'PENDING'
              AND decision_deadline <= ?
            """,
            (now_text,),
        )
        approved = connection.execute(
            """
            UPDATE approvals
            SET status = 'EXPIRED'
            WHERE status = 'APPROVED'
              AND use_deadline <= ?
            """,
            (now_text,),
        )
        return pending.rowcount + approved.rowcount

    def create_pending(
        self,
        call: ToolCall,
        summary: str,
        *,
        risk: str = "critical",
    ) -> Approval:
        if not isinstance(summary, str) or not summary.strip():
            raise ValueError("summary must be non-empty text")
        if risk not in {"low", "medium", "high", "critical"}:
            raise ValueError("invalid risk")

        now = self._now()
        now_text = format_timestamp(now)
        decision_deadline = now + self._decision_window
        deadline_text = format_timestamp(decision_deadline)
        call_hash = call.call_hash
        canonical_call = canonical_json(call.to_dict()).decode("utf-8")
        approval_id = str(uuid.uuid4())

        with connect_database(self._db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_due(connection, now_text)

            task = connection.execute(
                """
                SELECT t.agent_id, t.status, t.expires_at,
                       a.status AS agent_status,
                       COALESCE(
                           a.max_pending_approvals,
                           r.max_pending_approvals
                       ) AS max_pending_approvals
                FROM tasks AS t
                JOIN agents AS a ON a.agent_id = t.agent_id
                JOIN roles AS r ON r.role_id = a.role_id
                WHERE t.task_id = ?
                """,
                (call.task_id,),
            ).fetchone()

            if (
                task is None
                or task["agent_id"] != call.agent_id
                or task["status"] != "open"
                or task["agent_status"] != "active"
                or task["expires_at"] <= now_text
            ):
                raise ApprovalAuthorizationError("task is not open for this active agent")

            open_count = connection.execute(
                """
                SELECT COUNT(*)
                FROM approvals
                WHERE agent_id = ?
                  AND status IN ('PENDING', 'APPROVED')
                """,
                (call.agent_id,),
            ).fetchone()[0]

            if open_count >= task["max_pending_approvals"]:
                raise ApprovalLimitExceeded("agent has reached its open-approval limit")

            try:
                connection.execute(
                    """
                    INSERT INTO approvals (
                        approval_id, agent_id, task_id, call_hash, tool,
                        risk, summary, canonical_call, status,
                        created_at, decision_deadline
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
                    """,
                    (
                        approval_id,
                        call.agent_id,
                        call.task_id,
                        call_hash,
                        call.tool,
                        risk,
                        summary,
                        canonical_call,
                        now_text,
                        deadline_text,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ApprovalConflict("duplicate open approval or invalid approval data") from exc

            return Approval.from_row(self._get_row(connection, approval_id))

    def get(self, approval_id: str) -> Approval:
        with connect_database(self._db_path) as connection:
            return Approval.from_row(self._get_row(connection, approval_id))

    def list_pending(self, approver_id: str) -> list[Approval]:
        now_text = format_timestamp(self._now())

        with connect_database(self._db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_due(connection, now_text)

            approver = connection.execute(
                """
                SELECT 1
                FROM principals
                WHERE principal_id = ?
                  AND kind = 'approver'
                  AND status = 'active'
                """,
                (approver_id,),
            ).fetchone()
            if approver is None:
                raise ApprovalAuthorizationError("active approver not found")

            rows = connection.execute(
                """
                SELECT *
                FROM approvals
                WHERE status = 'PENDING'
                ORDER BY decision_deadline, created_at, approval_id
                """
            ).fetchall()

            return [Approval.from_row(row) for row in rows]

    def submit_decision(
        self,
        approval_id: str,
        approver_id: str,
        key_id: str,
        decision: ApprovalDecision,
        signature: bytes,
    ) -> Approval:
        decision = ApprovalDecision(decision)
        if not isinstance(signature, bytes):
            raise TypeError("signature must be bytes")

        now = self._now()
        now_text = format_timestamp(now)

        with connect_database(self._db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_due(connection, now_text)
            row = self._get_row(connection, approval_id)

            if row["status"] != ApprovalStatus.PENDING.value:
                if row["status"] == ApprovalStatus.EXPIRED.value:
                    connection.commit()
                raise ApprovalConflict("approval is not pending")

            message = approval_signature_message(
                approval_id=str(row["approval_id"]),
                approver_id=approver_id,
                call_hash=str(row["call_hash"]),
                decision=decision,
            )
            public_key = self._trust_store.public_key(
                connection,
                approver_id=approver_id,
                key_id=key_id,
                at=now,
            )
            verifier = Ed25519Signer.from_public_bytes(public_key)
            if not verifier.verify(message, signature):
                raise ApprovalSignatureError("invalid approval signature")

            new_status = (
                ApprovalStatus.APPROVED
                if decision is ApprovalDecision.APPROVE
                else ApprovalStatus.REJECTED
            )
            use_deadline = (
                format_timestamp(now + self._use_window)
                if decision is ApprovalDecision.APPROVE
                else None
            )

            updated = connection.execute(
                """
                UPDATE approvals
                SET status = ?, decided_at = ?, decided_by = ?,
                    decision_key_id = ?, signature = ?, use_deadline = ?
                WHERE approval_id = ?
                  AND status = 'PENDING'
                  AND decision_deadline > ?
                """,
                (
                    new_status.value,
                    now_text,
                    approver_id,
                    key_id,
                    signature.hex(),
                    use_deadline,
                    approval_id,
                    now_text,
                ),
            )
            if updated.rowcount != 1:
                raise ApprovalConflict("approval decision lost a state race")

            return Approval.from_row(self._get_row(connection, approval_id))

    def consume(
        self,
        approval_id: str,
        agent_id: str,
        call_hash: str,
    ) -> bool:
        now_text = format_timestamp(self._now())

        with connect_database(self._db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_due(connection, now_text)

            updated = connection.execute(
                """
                UPDATE approvals
                SET status = 'CONSUMED', consumed_at = ?
                WHERE approval_id = ?
                  AND status = 'APPROVED'
                  AND agent_id = ?
                  AND call_hash = ?
                  AND use_deadline > ?
                """,
                (now_text, approval_id, agent_id, call_hash, now_text),
            )
            return updated.rowcount == 1

    def expire_due(self) -> int:
        now_text = format_timestamp(self._now())

        with connect_database(self._db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self._expire_due(connection, now_text)

    def cancel(
        self,
        approval_id: str,
        reason: str,
        proof: OperatorProof,
    ) -> Approval:
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason must be non-empty text")

        now = self._now()
        now_text = format_timestamp(now)

        with connect_database(self._db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_due(connection, now_text)
            row = self._get_row(connection, approval_id)

            if row["status"] not in {
                ApprovalStatus.PENDING.value,
                ApprovalStatus.APPROVED.value,
            }:
                raise ApprovalConflict("approval is not cancellable")

            operator_id = verify_operator_proof(
                connection,
                proof,
                action="approval.cancel",
                parameters={
                    "approval_id": approval_id,
                    "reason": reason,
                },
                now=now,
            )

            updated = connection.execute(
                """
                UPDATE approvals
                SET status = 'CANCELLED',
                    cancelled_reason = ?,
                    cancelled_by = ?
                WHERE approval_id = ?
                  AND status IN ('PENDING', 'APPROVED')
                """,
                (reason, operator_id, approval_id),
            )
            if updated.rowcount != 1:
                raise ApprovalConflict("approval cancellation lost a state race")

            return Approval.from_row(self._get_row(connection, approval_id))
