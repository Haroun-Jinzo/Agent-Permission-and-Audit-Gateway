from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from gateway.canonical import canonical_json
from gateway.infra.repository import connect_database


class IdentityError(PermissionError):
    """Raised when an identity operation is not authorized or valid."""


@dataclass(frozen=True, slots=True)
class OperatorProof:
    key_id: str
    issued_at: str
    nonce: str
    signature: str


@dataclass(frozen=True, slots=True)
class RegisteredAgent:
    agent_id: str
    name: str
    role_id: str
    secret: str


@dataclass(frozen=True, slots=True)
class IssuedToken:
    token: str
    task_id: str
    expires_at: str


def utc_now() -> datetime:
    return datetime.now(UTC)


def format_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def operator_message(
    *, action: str, parameters: dict[str, str], issued_at: str, nonce: str
) -> bytes:
    return canonical_json(
        {
            "action": action,
            "issued_at": issued_at,
            "nonce": nonce,
            "parameters": parameters,
        }
    )


def verify_operator_proof(
    connection: sqlite3.Connection,
    proof: OperatorProof,
    *,
    action: str,
    parameters: dict[str, str],
    now: datetime | None = None,
) -> str:
    """Verify an active admin key and consume its one-time request nonce.

    Returns the key ID if valid, otherwise raises IdentityError.
    """
    current_time = now or utc_now()

    try:
        issued_time = datetime.fromisoformat(proof.issued_at.replace("Z", "+00:00"))
        signature = bytes.fromhex(proof.signature)
    except (ValueError, TypeError) as exc:
        raise IdentityError("invalid operator authorization") from exc

    if issued_time.tzinfo is None:
        raise IdentityError("invalid operator authorization")

    age_seconds = (current_time - issued_time).total_seconds()
    if age_seconds < -30 or age_seconds > 300 or not proof.nonce:
        raise IdentityError("operator authorization expired")

    row = connection.execute(
        """
        SELECT p.principal_id, p.status AS principal_status,
               k.public_key, k.status AS key_status,
               k.valid_from, k.valid_until
        FROM principal_keys AS k
        JOIN principals AS p ON p.principal_id = k.principal_id
        WHERE k.key_id = ? AND k.purpose = 'admin_auth'
          AND k.algorithm = 'ed25519'
        """,
        (proof.key_id,),
    ).fetchone()

    if row is None or row["principal_status"] != "active" or row["key_status"] != "active":
        raise IdentityError("operator is not authorized")

    if issued_time < datetime.fromisoformat(row["valid_from"].replace("Z", "+00:00")):
        raise IdentityError("operator key is not valid")

    valid_until = row["valid_until"]
    if valid_until and current_time >= datetime.fromisoformat(valid_until.replace("Z", "+00:00")):
        raise IdentityError("operator key is not valid")

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(row["public_key"]))
        public_key.verify(
            signature,
            operator_message(
                action=action,
                parameters=parameters,
                issued_at=proof.issued_at,
                nonce=proof.nonce,
            ),
        )
    except (ValueError, InvalidSignature) as exc:
        raise IdentityError("operator is not authorized") from exc

    try:
        connection.execute(
            "INSERT INTO operator_nonces (nonce, principal_id, used_at) VALUES (?, ?, ?)",
            (proof.nonce, row["principal_id"], format_timestamp(current_time)),
        )
    except sqlite3.IntegrityError as exc:
        raise IdentityError("operator authorization was already used") from exc

    return str(row["principal_id"])


class AgentRegistry:
    def __init__(self, db_path: str | Path):
        self._db_path = Path(db_path)

    def register_agent(self, *, name: str, role_id: str, proof: OperatorProof) -> RegisteredAgent:
        if not name.strip() or not role_id.strip():
            raise ValueError("name and role_id must be non-empty")

        agent_id = str(uuid.uuid4())
        secret = secrets.token_urlsafe(32)
        secret_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        now = format_timestamp(utc_now())

        with connect_database(self._db_path) as connection:
            operator_id = verify_operator_proof(
                connection,
                proof,
                action="agent.register",
                parameters={"name": name, "role_id": role_id},
            )
            connection.execute(
                """
                INSERT INTO agents (
                    agent_id, name, role_id, status, secret_hash,
                    secret_created_at, created_by, created_at
                ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (agent_id, name, role_id, secret_hash, now, operator_id, now),
            )

        # The plaintext secret is returned only now; the database stores its hash.
        return RegisteredAgent(agent_id, name, role_id, secret)

    def verify_agent_secret(self, agent_id: str, secret: str) -> tuple[str, str]:
        supplied_thash = hashlib.sha256(secret.encode("utf-8")).hexdigest()

        with connect_database(self._db_path) as connection:
            row = connection.execute(
                """
                SELECT secret_hash, role_id
                FROM agents
                WHERE agent_id = ? AND status = 'active'
                """,
                (agent_id,),
            ).fetchone()

        if row is None or not hmac.compare_digest(supplied_thash, row["secret_hash"]):
            raise IdentityError("agent authentication failed")

        return agent_id, str(row["role_id"])

    def revoke_agent(self, agent_id: str, proof: OperatorProof) -> None:
        with connect_database(self._db_path) as connection:
            verify_operator_proof(
                connection,
                proof,
                action="agent.revoke",
                parameters={"agent_id": agent_id},
            )
            cursor = connection.execute(
                """
                UPDATE agents
                SET status = 'revoked', revoked_at = ?
                WHERE agent_id = ? AND status != 'revoked'
                """,
                (format_timestamp(utc_now()), agent_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("agent not found or already revoked")


class TokenIssuer:
    def __init__(self, *, lifetime_seconds: int = 3600) -> None:
        if lifetime_seconds < 1:
            raise ValueError("lifetime_seconds must be positive")
        self._lifetime_seconds = lifetime_seconds

    def issue(
        self,
        connection: sqlite3.Connection,
        *,
        agent_id: str,
        task_id: str,
    ) -> IssuedToken:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        issued_at = utc_now()
        expires_at = issued_at.timestamp() + self._lifetime_seconds
        expiry = datetime.fromtimestamp(expires_at, UTC)

        connection.execute(
            """
            INSERT INTO agent_tokens (
                token_hash, agent_id, task_id, issued_at, expires_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                token_hash,
                agent_id,
                task_id,
                format_timestamp(issued_at),
                format_timestamp(expiry),
            ),
        )
        return IssuedToken(token, task_id, format_timestamp(expiry))
