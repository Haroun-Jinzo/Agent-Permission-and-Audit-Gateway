from __future__ import annotations

import argparse
from collections.abc import Callable
from pathlib import Path

from gateway.identity.registry import AgentRegistry, OperatorProof
from gateway.infra.repository import connect_database

ProofFactory = Callable[[str, str, str], OperatorProof]


def add_commands(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    agents = subparsers.add_parser("agents", help="Manage agents")
    commands = agents.add_subparsers(dest="agents_command", required=True)

    register = commands.add_parser("register", help="Register an agent")
    register.add_argument("--name", required=True)
    register.add_argument("--role-id", required=True)
    _add_operator_options(register)
    register.set_defaults(handler=register_agents)

    listing = commands.add_parser("list", help="List agents")
    _add_operator_options(listing)
    listing.set_defaults(handler=list_agents)

    revoke = commands.add_parser("revoke", help="Revoke an agent")
    revoke.add_argument("--agent-id", required=True)
    _add_operator_options(revoke)
    revoke.set_defaults(handler=revoke_agent)


def _add_operator_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--operator-key", required=True, help="Path to operator Ed25519 PEM key")
    parser.add_argument("--key-id", required=True, help="Registered admin_auth key ID")


def register_agents(args: argparse.Namespace) -> int:
    parameters = {"name": args.name, "role_id": args.role_id}
    proof = args.proof_factory("agent.register", parameters)

    registered = AgentRegistry(args.database).register_agent(
        name=args.name, role_id=args.role_id, proof=proof
    )
    print(f"Agent ID: {registered.agent_id}")
    print(f"Agent secret (shown once): {registered.secret}")
    return 0


def list_agents(args: argparse.Namespace) -> int:
    proof = args.proof_factory("agent.list", {})
    with connect_database(Path(args.database)) as connection:
        # Listing is an authenticated operator action too.
        from gateway.identity.registry import verify_operator_proof

        verify_operator_proof(
            connection,
            proof,
            action="agent.list",
            parameters={},
        )
        rows = connection.execute(
            """
            SELECT agent_id, name, role_id, status, created_at
            FROM agents
            ORDER BY name
            """
        ).fetchall()

    for row in rows:
        print(
            f"{row['agent_id']}\t{row['name']}\t"
            f"{row['role_id']}\t{row['status']}\t{row['created_at']}"
        )
    return 0


def revoke_agent(args: argparse.Namespace) -> int:
    proof = args.proof_factory("agent.revoke", {"agent_id": args.agent_id})
    AgentRegistry(args.database).revoke_agent(args.agent_id, proof)
    print(f"Revoked agent {args.agent_id}")
    return 0
