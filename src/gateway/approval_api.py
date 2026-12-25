from __future__ import annotations

import argparse
import hmac
import json
import os
import sqlite3
import sys
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from gateway.decision.approvals import (
    Approval,
    ApprovalAuthorizationError,
    ApprovalConflict,
    ApprovalDecision,
    ApprovalManager,
    ApprovalNotFound,
    ApprovalSignatureError,
)
from gateway.identity.registry import format_timestamp
from gateway.identity.trust_store import TrustStoreError

_MAX_BODY_BYTES = 16_384


def _approval_json(approval: Approval, *, include_call: bool) -> dict[str, Any]:
    result: dict[str, Any] = {
        "approval_id": approval.approval_id,
        "agent_id": approval.agent_id,
        "task_id": approval.task_id,
        "call_hash": approval.call_hash,
        "tool": approval.tool,
        "risk": approval.risk,
        "summary": approval.summary,
        "status": approval.status.value,
        "created_at": format_timestamp(approval.created_at),
        "decision_deadline": format_timestamp(approval.decision_deadline),
        "use_deadline": (
            format_timestamp(approval.use_deadline) if approval.use_deadline is not None else None
        ),
    }

    if include_call:
        result["canonical_call"] = approval.canonical_call

    return result


def make_handler(
    manager: ApprovalManager,
    *,
    api_tokens: Mapping[str, str],
) -> type[BaseHTTPRequestHandler]:
    if not api_tokens or any(
        not principal_id or not token for principal_id, token in api_tokens.items()
    ):
        raise ValueError("api_tokens must map approver IDs to non-empty tokens")
    if len(set(api_tokens.values())) != len(api_tokens):
        raise ValueError("each approver must have a unique API token")

    class ApprovalAPIHandler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def _authorize(self) -> str | None:
            supplied = self.headers.get("Authorization", "")
            if not supplied.startswith("Bearer "):
                self._send_json(401, {"error": "unauthorized"})
                return None

            token = supplied.removeprefix("Bearer ")
            for approver_id, expected_token in api_tokens.items():
                if hmac.compare_digest(expected_token, token):
                    return approver_id

            self._send_json(401, {"error": "Unauthorized"})
            return None

        def _read_json(self) -> dict[str, Any]:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                raise ValueError("Content-Length is required")

            length = int(raw_length)
            if length < 0 or length > _MAX_BODY_BYTES:
                raise ValueError("request body is too large")

            value = json.loads(self.rfile.read(length))
            if not isinstance(value, dict):
                raise ValueError("JSON request body must be an object")
            return value

        def do_GET(self) -> None:
            approver_id = self._authorize()
            if approver_id is None:
                return

            parsed = urlsplit(self.path)
            try:
                if parsed.path == "/v1/approvals":
                    query = parse_qs(parsed.query)
                    requested_ids = query.get("approver_id", [])
                    if requested_ids != [approver_id]:
                        self._send_json(403, {"error": "approver identity mismatch"})
                        return

                    approvals = manager.list_pending(approver_id)
                    self._send_json(
                        200,
                        {
                            "approvals": [
                                _approval_json(item, include_call=False) for item in approvals
                            ]
                        },
                    )
                    return

                prefix = "/v1/approvals/"
                if parsed.path.startswith(prefix):
                    approval_id = unquote(parsed.path[len(prefix) :])
                    if not approval_id or "/" in approval_id:
                        raise ValueError("invalid approval ID")

                    manager.list_pending(approver_id)
                    approval = manager.get(approval_id)
                    self._send_json(200, _approval_json(approval, include_call=True))
                    return

                self._send_json(404, {"error": "Not Found"})
            except ApprovalNotFound:
                self._send_json(404, {"error": "Approval not found"})
            except ApprovalAuthorizationError:
                self._send_json(403, {"error": "approver is not authorized"})
            except (ValueError, TypeError) as exc:
                self._send_json(400, {"error": str(exc)})

        def do_POST(self) -> None:
            approver_id = self._authorize()
            if approver_id is None:
                return

            prefix = "/v1/approvals/"
            suffix = "/decision"

            parsed = urlsplit(self.path)
            if not parsed.path.startswith(prefix) or not parsed.path.endswith(suffix):
                self._send_json(404, {"error": "Not Found"})
                return

            approval_id = unquote(parsed.path[len(prefix) : -len(suffix)])
            if not approval_id or "/" in approval_id:
                self._send_json(400, {"error": "invalid approval ID"})
                return

            try:
                body = self._read_json()
                required = {"approver_id", "key_id", "decision", "signature"}
                if set(body) != required:
                    raise ValueError("request has missing or unexpected fields")
                if body["approver_id"] != approver_id:
                    self._send_json(403, {"error": "approver identity mismatch"})
                    return

                signature = bytes.fromhex(body["signature"])
                decision = ApprovalDecision(body["decision"])

                approval = manager.submit_decision(
                    approval_id=approval_id,
                    approver_id=body["approver_id"],
                    key_id=body["key_id"],
                    decision=decision,
                    signature=signature,
                )

                self._send_json(200, _approval_json(approval, include_call=False))

            except ApprovalNotFound:
                self._send_json(404, {"error": "approval not found"})
            except ApprovalConflict as exc:
                self._send_json(409, {"error": str(exc)})
            except (ApprovalAuthorizationError, TrustStoreError):
                self._send_json(403, {"error": "decision signer is not authorized"})
            except ApprovalSignatureError:
                self._send_json(403, {"error": "invalid decision signature"})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
            except sqlite3.Error:
                self._send_json(500, {"error": "database operation failed"})

        def log_message(self, format_string: str, *args: object) -> None:
            # Do not log request headers or bodies, which may contain credentials.
            super().log_message(format_string, *args)

    return ApprovalAPIHandler


def serve_approvals(
    *,
    db_path: str,
    host: str = "127.0.0.1",
    port: int = 8080,
) -> None:
    raw_api_tokens = os.environ.get("GATEWAY_APPROVER_API_TOKENS")
    token_file = os.environ.get("GATEWAY_APPROVER_API_TOKENS_FILE")
    if raw_api_tokens and token_file:
        raise ValueError(
            "configure only one of GATEWAY_APPROVER_API_TOKENS and GATEWAY_APPROVER_API_TOKENS_FILE"
        )
    if token_file:
        raw_api_tokens = Path(token_file).read_text(encoding="utf-8")
    if not raw_api_tokens:
        raise ValueError(
            "GATEWAY_APPROVER_API_TOKENS or GATEWAY_APPROVER_API_TOKENS_FILE must be configured"
        )
    try:
        api_tokens = json.loads(raw_api_tokens)
    except json.JSONDecodeError as exc:
        raise ValueError("GATEWAY_APPROVER_API_TOKENS must be a JSON object") from exc
    if not isinstance(api_tokens, dict) or not all(
        isinstance(principal_id, str) and isinstance(token, str)
        for principal_id, token in api_tokens.items()
    ):
        raise ValueError("GATEWAY_APPROVER_API_TOKENS must map approver IDs to string tokens")

    manager = ApprovalManager(db_path)
    server = ThreadingHTTPServer(
        (host, port),
        make_handler(manager, api_tokens=api_tokens),
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gateway-approval-api",
        description="Serve the gateway approver HTTP API",
    )
    parser.add_argument("--database", required=True, help="Gateway SQLite database path")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)

    try:
        serve_approvals(db_path=args.database, host=args.host, port=args.port)
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f"gateway-approval-api: {exc}", file=sys.stderr)
        return 2
    return 0
