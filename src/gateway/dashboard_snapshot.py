from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from gateway.infra.repository import connect_database


def read_snapshot(
    db_path: str | Path,
    *,
    chain_id: str,
    task_id: str,
    after: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    if after < 0:
        raise ValueError("after must be a non-negative integer")
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")

    with closing(connect_database(Path(db_path))) as connection:
        if after == 0:
            rows = connection.execute(
                """
                SELECT seq, ts, kind, call_hash, body
                FROM audit_entries
                WHERE chain_id = ?
                ORDER BY seq DESC
                LIMIT ?
                """,
                (chain_id, limit),
            ).fetchall()
            rows.reverse()
        else:
            rows = connection.execute(
                """
                SELECT seq, ts, kind, call_hash, body
                FROM audit_entries
                WHERE chain_id = ? AND seq > ?
                ORDER BY seq
                LIMIT ?
                """,
                (chain_id, after, limit),
            ).fetchall()

        label_rows = connection.execute(
            """
            SELECT label
            FROM task_labels
            WHERE task_id = ?
            ORDER BY label
            """,
            (task_id,),
        ).fetchall()
        approval_rows = connection.execute(
            """
            SELECT approval_id, tool, risk, status
            FROM approvals
            WHERE agent_id = ?
            ORDER BY created_at DESC
            LIMIT 20
            """,
            (chain_id,),
        ).fetchall()
        metric_row = connection.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(SUM(json_extract(body, '$.decision') = 'ALLOW'), 0) AS allowed,
                COALESCE(SUM(json_extract(body, '$.decision') = 'BLOCK'), 0) AS blocked
            FROM audit_entries
            WHERE chain_id = ? AND kind = 'INTENT'
            """,
            (chain_id,),
        ).fetchone()
        pending_row = connection.execute(
            """
            SELECT COUNT(*) AS pending
            FROM approvals
            WHERE agent_id = ? AND status = 'PENDING'
            """,
            (chain_id,),
        ).fetchone()

    return {
        "events": [_safe_event(row) for row in rows],
        "labels": [str(row["label"]) for row in label_rows],
        "approvals": [
            {
                "approval_id": str(row["approval_id"]),
                "tool": str(row["tool"]),
                "risk": str(row["risk"]),
                "status": str(row["status"]),
            }
            for row in approval_rows
        ],
        "metrics": {
            "total": int(metric_row["total"]),
            "allowed": int(metric_row["allowed"]),
            "pending": int(pending_row["pending"]),
            "blocked": int(metric_row["blocked"]),
        },
    }


def _safe_event(row: sqlite3.Row) -> dict[str, Any]:
    body = json.loads(str(row["body"]))
    call_hash = row["call_hash"]
    rule_ids = body.get("rule_ids")

    return {
        "sequence": int(row["seq"]),
        "timestamp": str(row["ts"]),
        "kind": str(row["kind"]),
        "tool": body.get("tool"),
        "decision": body.get("decision"),
        "outcome": body.get("outcome"),
        "call_hash": call_hash if isinstance(call_hash, str) else None,
        "call_hash_prefix": call_hash[:12] if isinstance(call_hash, str) else None,
        "policy_version": body.get("policy_version"),
        "rule_ids": rule_ids if isinstance(rule_ids, list) else [],
    }
