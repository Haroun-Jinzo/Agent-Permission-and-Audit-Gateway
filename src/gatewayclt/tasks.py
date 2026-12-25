from __future__ import annotations

import argparse
import uuid
from collections.abc import Callable
from datetime import datetime

from gateway.identity.registry import IssuedToken, OperatorProof, format_timestamp
from gateway.ingress.authenticator import Authenticator

ProofFactory = Callable[[str, dict[str, str]], OperatorProof]


def add_commands(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    tasks = subparsers.add_parser("tasks", help="Manage tasks")
    commands = tasks.add_subparsers(dest="tasks_command", required=True)

    start = commands.add_parser("start", help="Start a task for an agent")
    start.add_argument("--agent-id", required=True)
    start.add_argument(
        "--expires-at",
        required=True,
        help="Timezone-aware ISO timestamp, e.g. 2026-12-10T12:00:00Z",
    )
    _add_operator_options(start)
    start.set_defaults(handler=start_task)

    close = commands.add_parser("close", help="Close a task for an agent")
    close.add_argument("--task-id", required=True)
    _add_operator_options(close)
    close.set_defaults(handler=close_task)


def _add_operator_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--operator-key", required=True, help="Path to operator Ed25519 PEM key")
    parser.add_argument("--key-id", required=True, help="Registered admin_auth key ID")


def start_task(args: argparse.Namespace) -> int:
    expiry = datetime.fromisoformat(args.expires_at.replace("Z", "+00:00"))
    if expiry.tzinfo is None:
        raise ValueError("--expires-at must include a timezone")

    task_id = str(uuid.uuid4())
    expiry_text = format_timestamp(expiry)
    parameters = {
        "agent_id": args.agent_id,
        "task_id": task_id,
        "expires_at": expiry_text,
    }
    proof = args.proof_factory("task.start", parameters)

    issued: IssuedToken = Authenticator(args.database).start_task(
        task_id=task_id,  # Add this parameter to Authenticator.start_task().
        agent_id=args.agent_id,
        expires_at=expiry,
        proof=proof,
    )
    print(f"Task ID: {issued.task_id}")
    print(f"Task token (shown once): {issued.token}")
    print(f"Token expires: {issued.expires_at}")
    return 0


def close_task(args: argparse.Namespace) -> int:
    proof = args.proof_factory("task.close", {"task_id": args.task_id})
    Authenticator(args.database).close_task(args.task_id, proof)
    print(f"Closed task {args.task_id}")
    return 0
