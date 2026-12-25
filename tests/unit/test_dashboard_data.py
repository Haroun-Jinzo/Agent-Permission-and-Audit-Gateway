from __future__ import annotations

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from gateway.dashboard_snapshot import read_snapshot
from gateway.evidence.audit import AuditWriter
from gateway.infra.repository import Repository
from gateway.main import _dashboard_snapshot_route


def test_read_snapshot_returns_safe_events_and_database_wide_metrics(tmp_path) -> None:
    db_path = tmp_path / "gateway.sqlite3"
    Repository(db_path)
    writer = AuditWriter(db_path, "demo-agent")
    writer.append_intent(
        fields={
            "task_id": "demo-task",
            "tool": "read_file",
            "call_hash": "a" * 64,
            "decision": "ALLOW",
            "rule_ids": ["public-read"],
            "policy_version": "demo-v1",
            "arguments": {"path": "/private/example"},
        },
        timestamp="2026-01-01T00:00:00Z",
    )
    writer.append_intent(
        fields={
            "task_id": "demo-task",
            "tool": "send_email",
            "call_hash": "b" * 64,
            "decision": "BLOCK",
            "rule_ids": ["taint-egress-block"],
            "policy_version": "demo-v1",
        },
        timestamp="2026-01-01T00:00:01Z",
    )

    snapshot = read_snapshot(
        db_path,
        chain_id="demo-agent",
        task_id="demo-task",
    )

    assert snapshot["metrics"] == {
        "total": 2,
        "allowed": 1,
        "pending": 0,
        "blocked": 1,
    }
    assert snapshot["events"][0]["call_hash"] == "a" * 64
    assert snapshot["events"][0]["rule_ids"] == ["public-read"]
    assert "arguments" not in snapshot["events"][0]


def test_read_snapshot_limits_initial_history_and_rejects_invalid_cursor(tmp_path) -> None:
    db_path = tmp_path / "gateway.sqlite3"
    Repository(db_path)
    writer = AuditWriter(db_path, "demo-agent")
    for sequence in range(1, 4):
        writer.append_intent(
            fields={
                "task_id": "demo-task",
                "tool": "read_file",
                "call_hash": f"{sequence:064x}",
                "decision": "ALLOW",
            },
            timestamp=f"2026-01-01T00:00:0{sequence}Z",
        )

    snapshot = read_snapshot(
        db_path,
        chain_id="demo-agent",
        task_id="demo-task",
        after=1,
        limit=1,
    )

    assert [item["sequence"] for item in snapshot["events"]] == [2]

    with pytest.raises(ValueError, match="after"):
        read_snapshot(db_path, chain_id="demo-agent", task_id="demo-task", after=-1)


def test_gateway_snapshot_route_returns_metadata_only_data(tmp_path) -> None:
    db_path = tmp_path / "gateway.sqlite3"
    Repository(db_path)
    app = Starlette(routes=[_dashboard_snapshot_route(db_path)])

    with TestClient(app) as client:
        response = client.get("/demo/dashboard/snapshot?after=0")
        invalid_cursor = client.get("/demo/dashboard/snapshot?after=-1")

    assert response.status_code == 200
    assert response.json()["metrics"] == {
        "total": 0,
        "allowed": 0,
        "pending": 0,
        "blocked": 0,
    }
    assert response.json()["events"] == []
    assert invalid_cursor.status_code == 400
