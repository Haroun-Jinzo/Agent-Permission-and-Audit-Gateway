from __future__ import annotations

import argparse
import getpass
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.canonical import call_hash
from gateway.decision.approvals import (
    ApprovalDecision,
    approval_signature_message,
)


class ApprovalCLIError(ValueError):
    """Raised when an approval CLI operation cannot be completed."""


def add_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    approvals = subparsers.add_parser("approvals", help="Review tool approvals")
    commands = approvals.add_subparsers(dest="approvals_command", required=True)

    listing = commands.add_parser("list", help="List pending approvals")
    _add_api_options(listing)
    listing.set_defaults(handler=list_approvals)

    show = commands.add_parser("show", help="Show an approval and its call")
    show.add_argument("approval_id")
    _add_api_options(show)
    show.set_defaults(handler=show_approval)

    for name, decision, help_text in (
        ("approve", ApprovalDecision.APPROVE, "Approve a pending request"),
        ("reject", ApprovalDecision.REJECT, "Reject a pending request"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("approval_id")
        command.add_argument("--key-id", required=True)
        command.add_argument(
            "--private-key",
            required=True,
            help="Local approver Ed25519 PEM key; never sent to the gateway",
        )
        _add_api_options(command)
        command.set_defaults(handler=decide_approval, decision=decision)

    watch = commands.add_parser("watch", help="Poll for pending approvals")
    watch.add_argument("--interval", type=float, default=3.0)
    _add_api_options(watch)
    watch.set_defaults(handler=watch_approvals)


def _add_api_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--approver-id",
        required=True,
        help="Registered approver principal ID",
    )


def _api_request(
    args: argparse.Namespace,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base_url = os.environ.get("GATEWAY_URL", "").rstrip("/")
    api_token = os.environ.get("GATEWAY_APPROVER_API_TOKEN")
    if not base_url:
        raise ApprovalCLIError("set GATEWAY_URL to the gateway HTTPS URL")
    if not api_token:
        raise ApprovalCLIError("set GATEWAY_APPROVER_API_TOKEN")

    parsed_base_url = urllib.parse.urlsplit(base_url)
    if parsed_base_url.scheme != "https" and not (
        parsed_base_url.scheme == "http"
        and parsed_base_url.hostname in {"localhost", "127.0.0.1", "::1"}
    ):
        raise ApprovalCLIError(
            "GATEWAY_URL must use HTTPS (HTTP is allowed only for loopback testing)"
        )
    if (
        parsed_base_url.hostname is None
        or parsed_base_url.username is not None
        or parsed_base_url.password is not None
        or parsed_base_url.query
        or parsed_base_url.fragment
    ):
        raise ApprovalCLIError("GATEWAY_URL is invalid")

    body = (
        json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
    )
    request = urllib.request.Request(  # noqa: S310
        base_url + path,
        data=body,
        method=method,
        headers={
            "Authorization": f"Bearer {api_token}",
            "Accept": "application/json",
            **({"Content-Type": "application/json"} if body is not None else {}),
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310
            result = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        try:
            error_body = json.loads(exc.read())
            detail = error_body.get("error", "request failed")
        except (json.JSONDecodeError, AttributeError):
            detail = "request failed"
        raise ApprovalCLIError(f"gateway returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise ApprovalCLIError(f"cannot reach gateway: {exc.reason}") from exc

    if not isinstance(result, dict):
        raise ApprovalCLIError("gateway returned an invalid response")
    return result


def _approval_path(approval_id: str) -> str:
    return "/v1/approvals/" + urllib.parse.quote(approval_id, safe="")


def _list_pending(args: argparse.Namespace) -> list[dict[str, Any]]:
    query = urllib.parse.urlencode({"approver_id": args.approver_id})
    result = _api_request(args, "GET", f"/v1/approvals?{query}")
    approvals = result.get("approvals")
    if not isinstance(approvals, list):
        raise ApprovalCLIError("gateway response has no approvals list")
    return approvals


def list_approvals(args: argparse.Namespace) -> int:
    approvals = _list_pending(args)
    if not approvals:
        print("No pending approvals.")
        return 0

    for item in approvals:
        print(
            f"{item['approval_id']}\t{item['risk']}\t{item['tool']}\t"
            f"{item['agent_id']}\t{item['decision_deadline']}\t"
            f"{item['summary']}"
        )
    return 0


def _show(args: argparse.Namespace) -> dict[str, Any]:
    result = _api_request(
        args,
        "GET",
        _approval_path(args.approval_id),
    )

    if result.get("approval_id") != args.approval_id:
        raise ApprovalCLIError("gateway returned a different approval")
    return result


def show_approval(args: argparse.Namespace) -> int:
    print(json.dumps(_show(args), indent=2, sort_keys=True))
    return 0


def _load_approver_key(path: str) -> Ed25519PrivateKey:
    key_bytes = Path(path).read_bytes()
    try:
        key = serialization.load_pem_private_key(key_bytes, password=None)
    except TypeError:
        passphrase = getpass.getpass("Approver key passphrase: ")
        key = serialization.load_pem_private_key(
            key_bytes,
            password=passphrase.encode("utf-8"),
        )

    if not isinstance(key, Ed25519PrivateKey):
        raise ApprovalCLIError("approver key must be an Ed25519 private key")
    return key


def decide_approval(args: argparse.Namespace) -> int:
    approval = _show(args)

    canonical_call = approval.get("canonical_call")
    if isinstance(canonical_call, str):
        try:
            canonical_call = json.loads(canonical_call)
        except json.JSONDecodeError as exc:
            raise ApprovalCLIError("stored canonical call is invalid JSON") from exc

    if not isinstance(canonical_call, dict):
        raise ApprovalCLIError("approval has no valid canonical call")

    stored_hash = approval.get("call_hash")
    if not isinstance(stored_hash, str):
        raise ApprovalCLIError("approval has no stored call hash")

    recomputed_hash = call_hash(canonical_call)
    if not hmac.compare_digest(recomputed_hash, stored_hash):
        raise ApprovalCLIError("call hash mismatch; refusing to sign or submit this decision")

    if approval.get("status") != "PENDING":
        raise ApprovalCLIError("approval is not pending")

    decision: ApprovalDecision = args.decision
    message = approval_signature_message(
        approval_id=args.approval_id,
        approver_id=args.approver_id,
        call_hash=recomputed_hash,
        decision=decision,
    )

    # The private key is loaded and used only on the approver's machine.
    signature = _load_approver_key(args.private_key).sign(message)

    result = _api_request(
        args,
        "POST",
        _approval_path(args.approval_id) + "/decision",
        {
            "approver_id": args.approver_id,
            "key_id": args.key_id,
            "decision": decision.value,
            "signature": signature.hex(),
        },
    )

    print(f"{result['approval_id']}: {result['status']}")
    return 0


def watch_approvals(args: argparse.Namespace) -> int:
    if args.interval <= 0:
        raise ApprovalCLIError("--interval must be greater than zero")

    previous: dict[str, dict[str, Any]] = {}
    print("Watching for pending approvals. Press Ctrl-C to stop.")

    try:
        while True:
            current_items = _list_pending(args)
            current = {
                item["approval_id"]: item
                for item in current_items
                if isinstance(item, dict) and isinstance(item.get("approval_id"), str)
            }

            for approval_id in current.keys() - previous.keys():
                item = current[approval_id]
                print(
                    f"Pending: {approval_id} [{item.get('risk')}] "
                    f"{item.get('tool')} — {item.get('summary')}",
                    flush=True,
                )

            for approval_id in previous.keys() - current.keys():
                args.approval_id = approval_id
                try:
                    final_state = _show(args)
                    print(
                        f"Updated: {approval_id} -> {final_state.get('status')}",
                        flush=True,
                    )
                except ApprovalCLIError as exc:
                    print(f"Approval {approval_id} is no longer available: {exc}")

            previous = current
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped watching.")
        return 0
