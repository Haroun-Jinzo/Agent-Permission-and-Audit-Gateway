from __future__ import annotations

import argparse
import secrets
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.identity.registry import OperatorProof, operator_message
from gateway.settings import Settings
from gatewayclt import agents, approvals, policies, tasks

def _load_operator_key(path: str) -> Ed25519PrivateKey:
    key_path = Path(path)
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("operator key must be an Ed25519 private key")
    return key

def _proof_factory(key_id: str, private_key: Ed25519PrivateKey,) -> Callable[[str, dict[str, str]], OperatorProof]:
    def make_proof(action: str, parameters: dict[str, str]) -> OperatorProof:
        issued_at = (
            datetime.now(timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )
        nonce = secrets.token_urlsafe(24)
        signature = private_key.sign(
            operator_message(
                action=action,
                parameters=parameters,
                issued_at=issued_at,
                nonce=nonce,
            )
        ).hex()
        return OperatorProof(
            key_id=key_id,
            issued_at=issued_at,
            nonce=nonce,
            signature=signature,
        )

    return make_proof

def build_parser() -> argparse.ArgumentParser:
    settings = Settings.from_env()
    parser = argparse.ArgumentParser(prog="gatewayctl")
    parser.add_argument("--database", default=str(settings.db_path), help="Gateway SQLite database path")
    commands = parser.add_subparsers(dest="command", required=True)
    agents.add_commands(commands)
    tasks.add_commands(commands)
    policies.add_commands(commands)
    approvals.add_commands(commands)
    return parser

def main(argv: list[str] | None=None) -> int:
    args = build_parser().parse_args(argv)

    if args.command in {"agents", "tasks"}:
        private_key = _load_operator_key(args.operator_key)
        args.proof_factory = _proof_factory(args.key_id, private_key)
    try:
        return int(args.handler(args))
    except (PermissionError, ValueError, OSError, sqlite3.Error) as exc:
        print(f"gatewayctl: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
