from __future__ import annotations

from collections.abc import Collection
from typing import Protocol

class CredentialUnavailableError(Exception):
    """Raised when a required tool credential is not available"""

class CredentialProvider(Protocol):
    """Resolve a tool credential, preferably from a secret manager"""

    def credential_for(self, role: str, tool: str) -> str | None:
        """Return the credential for this role and tool, or None if absent."""
        ...

class CredentialBroker:
    def __init__(
        self,
        provider: CredentialProvider,
        *,
        credential_required_tools: Collection[str],
    ) -> None:
        self._provider = provider
        self._credential_required_tools = frozenset(credential_required_tools)


        if not all(
            isinstance(tool, str) and tool.strip()
            for tool in credential_required_tools
        ):
            raise ValueError("credential_required_tools must contain tool names")

    def resolve(self, *, role: str, tool: str) -> str:
        if not isinstance(role, str) or not role.strip():
            raise ValueError("role must be a non-empty string")
        if not isinstance(tool, str) or not tool.strip():
            raise ValueError("tool must be a non-empty string")

        if tool not in self._credential_required_tools:
            return ""

        credential = self._provider.credential_for(role=role, tool=tool)
        if not isinstance(credential, str) or not credential:
            raise CredentialUnavailableError(f"No credential is available for tool {tool!r}")

        return credential