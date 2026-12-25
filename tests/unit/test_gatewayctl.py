from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.identity.registry import operator_message
from gatewayclt import agents as agents_cli
from gatewayclt.main import main


def write_operator_key(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return key


def test_agent_register_command_prints_secret_once(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    key_path = tmp_path / "operator.pem"
    private_key = write_operator_key(key_path)
    received: dict[str, object] = {}

    class FakeRegistry:
        def __init__(self, database: str) -> None:
            received["database"] = database

        def register_agent(
            self,
            *,
            name: str,
            role_id: str,
            proof,
        ) -> SimpleNamespace:
            received["name"] = name
            received["role_id"] = role_id
            received["proof"] = proof
            return SimpleNamespace(
                agent_id="agent-123",
                name=name,
                role_id=role_id,
                secret="one-time-secret",
            )

    monkeypatch.setattr(agents_cli, "AgentRegistry", FakeRegistry)

    result = main(
        [
            "--database",
            str(tmp_path / "gateway.sqlite"),
            "agents",
            "register",
            "--name",
            "example-agent",
            "--role-id",
            "analyst-role",
            "--operator-key",
            str(key_path),
            "--key-id",
            "admin-key",
        ]
    )

    output = capsys.readouterr().out
    assert result == 0
    assert output.count("one-time-secret") == 1
    assert "secret_hash" not in output

    proof = received["proof"]
    private_key.public_key().verify(
        bytes.fromhex(proof.signature),
        operator_message(
            action="agent.register",
            parameters={
                "name": "example-agent",
                "role_id": "analyst-role",
            },
            issued_at=proof.issued_at,
            nonce=proof.nonce,
        ),
    )


def test_policy_validate_command_uses_project_loader(capsys) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    policy_path = repo_root / "spec" / "example-policy.yaml"
    manifests_path = repo_root / "spec" / "example-manifests.yaml"

    result = main(
        [
            "policies",
            "validate",
            "--policy",
            str(policy_path),
            "--manifests",
            str(manifests_path),
        ]
    )

    output = capsys.readouterr().out
    assert result == 0
    assert "Valid policy:" in output
    assert "Content hash:" in output
