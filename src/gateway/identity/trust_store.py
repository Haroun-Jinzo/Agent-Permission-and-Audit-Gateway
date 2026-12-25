from __future__ import annotations

import sqlite3
from datetime import datetime

from gateway.identity.registry import format_timestamp


class TrustStoreError(PermissionError):
    """Raised when an approval singer is not trusted."""


class TrustStore:
    def public_key(
        self,
        connection: sqlite3.Connection,
        *,
        approver_id: str,
        key_id: str,
        at: datetime,
    ) -> bytes:
        if at.tzinfo is None or at.utcoffset() is None:
            raise ValueError("at must be timezone-aware")

        timestamp = format_timestamp(at)

        row = connection.execute(
            """
            SELECT k.public_key
            FROM principal_keys AS k
            JOIN principals AS p ON p.principal_id = k.principal_id
            WHERE p.principal_id = ?
              AND p.kind = 'approver'
              AND p.status = 'active'
              AND k.key_id = ?
              AND k.purpose = 'approval_signing'
              AND k.algorithm = 'ed25519'
              AND k.status = 'active'
              AND k.valid_from <= ?
              AND (k.valid_until IS NULL OR k.valid_until > ?)
            """,
            (approver_id, key_id, timestamp, timestamp),
        ).fetchone()

        if row is None:
            raise TrustStoreError("approver signing key is not active or valid ")

        try:
            key_bytes = bytes.fromhex(row["public_key"])
        except ValueError as exc:
            raise TrustStoreError("stored public key is malformed") from exc

        if len(key_bytes) != 32:
            raise TrustStoreError("stored public key has the wrong length")

        return key_bytes
