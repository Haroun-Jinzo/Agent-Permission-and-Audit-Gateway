from __future__ import annotations

import argparse

import yaml

from gateway.infra.loader import load_config


def add_commands(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    policies = subparsers.add_parser("policies", help="Inspect and validate policies")
    commands = policies.add_subparsers(dest="policies_command", required=True)

    validate = commands.add_parser("validate", help="Validate policy and manifests")
    _add_paths(validate)
    validate.set_defaults(handler=validate_policy)

    show = commands.add_parser("show", help="Show a validated policy")
    _add_paths(show)
    show.set_defaults(handler=show_policy)


def _add_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy", required=True, help="Policy YAML file")
    parser.add_argument("--manifests", required=True, help="Manifest YAML file")


def validate_policy(args: argparse.Namespace) -> int:
    config = load_config(args.policy, args.manifests)
    print(f"Valid policy: {config.policy.name} version {config.policy.version}")
    print(f"Content hash: {config.policy.content_hash}")
    return 0


def show_policy(args: argparse.Namespace) -> int:
    config = load_config(args.policy, args.manifests)
    print(yaml.safe_dump(config.policy.document, sort_keys=False), end="")
    return 0
