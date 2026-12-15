from __future__ import annotations

import hashlib
import secrets
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gateway.identity.registry import (
    IdentityError,
    IssuedToken,
    OperatorProof,
    TokenIssuer,
    format_timestamp,
    utc_now,
    verify_operator_proof,
)
from gateway.infra.repository import connect_database
from gateway.ingress.rate_limiter import AgentLimits


class AuthenticationError(PermissionError):
    """Raised when an agent token is invalid or no longer usable."""


@dataclass(frozen=True, slots=True)
class AuthenticatedAgent:
    """Represents an authenticated agent with its associated identity and token information."""
    agent_id: str
    role_id: str
    role_name: str
    task_id: str
    expires_at: datetime
    limits: AgentLimits

class Authenticator:
    """Handles the authentication of agents using tokens and operator proofs."""

    def __init__(self, db_path: str | Path, *, token_lifetime_seconds: int = 3600) -> None:
        self.db_path = Path(db_path)
        self._token_issuer = TokenIssuer(lifetime_seconds=token_lifetime_seconds)

    def start_task(self, *, task_id: str, agent_id: str, expires_at: datetime, proof: OperatorProof) -> IssuedToken:
        now = utc_now()
        if expires_at.tzinfo is None or expires_at <= now:
            raise ValueError("expires_at must be a future timezone-aware datetime.")

        task_expiry = format_timestamp(expires_at)

        with connect_database(self.db_path) as connection:
            operator_id = verify_operator_proof(
                connection,
                proof,
                action="task.start",
                parameters={
                    "agent_id": agent_id,
                    "task_id": task_id,
                    "expires_at": task_expiry,
                },
                now=now,
            )
            agent = connection.execute(
                "SELECT 1 FROM agents WHERE agent_id = ? AND status = 'active'",
                (agent_id,),
            ).fetchone()
            if agent is None:
                raise ValueError("active agent not found")

            connection.execute(
                """
                INSERT INTO tasks (
                    task_id, agent_id, status, started_by, created_at, expires_at
                ) VALUES (?, ?, 'open', ?, ?, ?)
                """,
                (
                    task_id,
                    agent_id,
                    operator_id,
                    format_timestamp(now),
                    task_expiry,
                ),
            )

            # Token expiry cannot exceed the task's expiry
            return self._token_issuer.issue(
                connection,
                agent_id=agent_id,
                task_id=task_id,
            )

    def authenticate(self, *, token: str, task_id: str, now: datetime | None = None) -> AuthenticatedAgent:
        current = now or utc_now()
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

        with connect_database(self.db_path) as connection:
            row = connection.execute(
                """
                SELECT t.agent_id, t.task_id, t.expires_at, t.revoked_at,
                       a.role_id, a.status AS agent_status,
                       r.name AS role_name,
                       COALESCE(a.rate_limit_per_min, r.rate_limit_per_min)
                           AS rate_limit_per_min,
                       COALESCE(a.max_concurrent, r.max_concurrent)
                           AS max_concurrent,
                       COALESCE(a.max_pending_approvals, r.max_pending_approvals)
                           AS max_pending_approvals,
                       task.status AS task_status, task.expires_at AS task_expires_at
                FROM agent_tokens AS t
                JOIN agents AS a ON a.agent_id = t.agent_id
                JOIN roles AS r ON r.role_id = a.role_id
                JOIN tasks AS task ON task.task_id = t.task_id
                WHERE t.token_hash = ?
                """,
                (token_hash,),).fetchone()

        if row is None:
            raise AuthenticationError("authentication failed.")

        token_expiry = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        task_expiry = datetime.fromisoformat(
            row["task_expires_at"].replace("Z", "+00:00")
        )

        if (
            row["revoked_at"] is not None
            or row["task_id"] != task_id
            or row["agent_status"] != "active"
            or row["task_status"] != "open"
            or current >= token_expiry
            or current >= task_expiry
        ):
            raise AuthenticationError("authentication failed")

        return AuthenticatedAgent(
            agent_id=str(row["agent_id"]),
            role_id=str(row["role_id"]),
            role_name=str(row["role_name"]),
            task_id=str(row["task_id"]),
            expires_at=token_expiry,
            limits=AgentLimits(
                rate_limit_per_min=row["rate_limit_per_min"],
                max_concurrent=row["max_concurrent"],
                max_pending_approvals=row["max_pending_approvals"],
            ),
        )

    def close_task(self, task_id: str, proof: OperatorProof) -> None:
        with connect_database(self.db_path) as connection:
            operator_id = verify_operator_proof(
                connection,
                proof,
                action="task.close",
                parameters={"task_id": task_id},
            )
            cursor = connection.execute(
                """
                UPDATE tasks SET status = 'closed', closed_at = ?
                WHERE task_id = ? AND status = 'open'
                """,
                (format_timestamp(utc_now()), task_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("task not found or already closed")