from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def test_compose_isolates_agent_tools_and_admin_api() -> None:
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    config: dict[str, Any] = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = config["services"]
    networks = config["networks"]

    assert networks["tool-net"]["internal"] is True
    assert networks["agent-net"]["internal"] is True
    assert services["agent"]["networks"] == ["agent-net"]
    assert set(services["gateway"]["networks"]) == {"agent-net", "tool-net"}
    assert services["fake-mail"]["networks"] == ["tool-net"]
    assert services["admin-api"]["networks"] == ["admin-net"]
    assert "ports" not in services["fake-mail"]
    assert "ports" not in services["gateway"]
    assert services["admin-api"]["ports"] == ["127.0.0.1:8080:8080"]
