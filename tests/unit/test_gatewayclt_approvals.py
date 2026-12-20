from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.canonical import call_hash
from gateway.decision.approvals import (
    ApprovalDecision,
    approval_signature_message,
)
from gatewayclt import approvals as approvals_cli
from gatewayclt.main import build_parser, main


def write_approver_key(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return key


def test_approval_subcommands_parse_without_duplicate_options() -> None:
    args = build_parser().parse_args(
        [
            "approvals",
            "approve",
            "approval-1",
            "--approver-id",
            "approver-1",
            "--key-id",
            "key-1",
            "--private-key",
            "approver.pem",
        ]
    )

    assert args.handler is approvals_cli.decide_approval
    assert args.approver_id == "approver-1"
    assert args.decision is ApprovalDecision.APPROVE


def test_decision_recomputes_hash_and_sends_only_signature(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    key_path = tmp_path / "approver.pem"
    private_key = write_approver_key(key_path)
    call = {
        "agent_id": "agent-1",
        "task_id": "task-1",
        "tool": "send_email",
        "arguments": {"to": "person@example.test", "body": "Hello"},
    }
    digest = call_hash(call)
    calls: list[tuple[str, str, dict[str, object] | None]] = []

    def fake_request(_args, method, path, payload=None):
        calls.append((method, path, payload))
        if method == "GET":
            return {
                "approval_id": "approval-1",
                "canonical_call": json.dumps(call),
                "call_hash": digest,
                "status": "PENDING",
            }
        return {"approval_id": "approval-1", "status": "APPROVED"}

    monkeypatch.setenv("GATEWAY_URL", "https://gateway.example")
    monkeypatch.setenv("GATEWAY_APPROVER_API_TOKEN", "test-token")
    monkeypatch.setattr(approvals_cli, "_api_request", fake_request)
    monkeypatch.setattr(
        approvals_cli,
        "_load_approver_key",
        lambda _path: private_key,
    )

    result = main(
        [
            "approvals",
            "approve",
            "approval-1",
            "--approver-id",
            "approver-1",
            "--key-id",
            "key-1",
            "--private-key",
            str(key_path),
        ]
    )

    assert result == 0
    assert calls[0][0:2] == ("GET", "/v1/approvals/approval-1")
    method, path, payload = calls[1]
    assert method == "POST"
    assert path == "/v1/approvals/approval-1/decision"
    assert payload is not None
    assert set(payload) == {"approver_id", "key_id", "decision", "signature"}
    assert "private_key" not in repr(payload)
    private_key.public_key().verify(
        bytes.fromhex(str(payload["signature"])),
        approval_signature_message(
            approval_id="approval-1",
            approver_id="approver-1",
            call_hash=digest,
            decision=ApprovalDecision.APPROVE,
        ),
    )
    assert "approval-1: APPROVED" in capsys.readouterr().out


def test_hash_mismatch_aborts_before_loading_key_or_posting(
    monkeypatch,
    capsys,
) -> None:
    call = {
        "agent_id": "agent-1",
        "task_id": "task-1",
        "tool": "send_email",
        "arguments": {"to": "person@example.test", "body": "Hello"},
    }
    methods: list[str] = []

    def fake_request(_args, method, _path, _payload=None):
        methods.append(method)
        return {
            "approval_id": "approval-1",
            "canonical_call": json.dumps(call),
            "call_hash": "0" * 64,
            "status": "PENDING",
        }

    def fail_if_key_loaded(_path: str) -> Ed25519PrivateKey:
        raise AssertionError("CLI must abort before loading the private key")

    monkeypatch.setenv("GATEWAY_URL", "https://gateway.example")
    monkeypatch.setenv("GATEWAY_APPROVER_API_TOKEN", "test-token")
    monkeypatch.setattr(approvals_cli, "_api_request", fake_request)
    monkeypatch.setattr(approvals_cli, "_load_approver_key", fail_if_key_loaded)

    result = main(
        [
            "approvals",
            "approve",
            "approval-1",
            "--approver-id",
            "approver-1",
            "--key-id",
            "key-1",
            "--private-key",
            "not-read.pem",
        ]
    )

    assert result == 2
    assert methods == ["GET"]
    assert "call hash mismatch" in capsys.readouterr().err


def test_api_token_is_not_sent_over_non_loopback_http(
    monkeypatch,
) -> None:
    monkeypatch.setenv("GATEWAY_URL", "http://gateway.example")
    monkeypatch.setenv("GATEWAY_APPROVER_API_TOKEN", "test-token")

    def unexpected_request(*_args, **_kwargs):
        raise AssertionError("HTTP request must not be sent")

    monkeypatch.setattr("urllib.request.urlopen", unexpected_request)

    with pytest.raises(approvals_cli.ApprovalCLIError, match="must use HTTPS"):
        approvals_cli._api_request(
            SimpleNamespace(),
            "GET",
            "/v1/approvals?approver_id=approver-1",
        )
