from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
from typing import cast

from gateway.decision.models import DataLabel

type JsonValue = str | int | float | bool | list["JsonValue"] | dict[str, "JsonValue"] | None

_DEFAULT_SENSITIVE_FIELDS = frozenset(
    {
        "api_key",
        "authorization",
        "credential",
        "credentials",
        "password",
        "secret",
        "secret_hash",
        "token",
        "access_token",
        "refresh_token",
        "private_key",
        "client_secret",
    }
)
_REDACTED = "[REDACTED]"


class ResponseFilterError(ValueError):
    """Raised when a tool result cannot be safely converted for a response."""


class ResponseFilter:
    def __init__(
        self,
        *,
        sensitive_fields: Collection[str] = _DEFAULT_SENSITIVE_FIELDS,
    ) -> None:
        if isinstance(sensitive_fields, str):
            raise ValueError("sensitive_fields must be a collection of field names")
        if not all(isinstance(name, str) and name.strip() for name in sensitive_fields):
            raise ValueError("sensitive_fields must contain non-empty strings")

        self._sensitive_fields = frozenset(self._normalize_name(name) for name in sensitive_fields)

    def filter(
        self,
        result: object,
        *,
        labels: object,
        secrets: object = (),
    ) -> FilteredResponse:
        if isinstance(labels, (str, bytes)) or not all(
            isinstance(label, DataLabel) for label in cast(Collection[object], labels)
        ):
            raise TypeError("labels must contain only DataLabel values")

        if isinstance(secrets, (str, bytes)) or not all(
            isinstance(secret, str) for secret in cast(Collection[object], secrets)
        ):
            raise TypeError("secrets must contain only strings")

        label_values = cast(Collection[DataLabel], labels)
        secret_values_source = cast(Collection[str], secrets)
        secret_values = tuple(
            sorted((secret for secret in secret_values_source if secret), key=len, reverse=True)
        )

        safe_data = self._sanitize(result, secret_values)
        return FilteredResponse(
            data=safe_data,
            labels=frozenset(label_values) | {DataLabel.UNTRUSTED},
        )

    def _sanitize(self, value: object, secrets: tuple[str, ...]) -> JsonValue:
        if value is None or isinstance(value, (bool, int, float)):
            return value

        if isinstance(value, str):
            return self._redact_text(value, secrets)

        if isinstance(value, Enum):
            return self._sanitize(value.value, secrets)

        if isinstance(value, Mapping):
            safe_mapping: dict[str, JsonValue] = {}
            for key, nested in value.items():
                if not isinstance(key, str):
                    raise ResponseFilterError("tool result contains a non-string mapping key")

                safe_key = self._redact_text(key, secrets)
                if self._normalize_name(key) in self._sensitive_fields:
                    safe_mapping[safe_key] = _REDACTED
                else:
                    safe_mapping[safe_key] = self._sanitize(nested, secrets)

            return safe_mapping

        if is_dataclass(value) and not isinstance(value, type):
            return {
                item.name: self._sanitize(getattr(value, item.name), secrets)
                for item in fields(value)
            }

        if isinstance(value, (list, tuple, set, frozenset)):
            return [self._sanitize(item, secrets) for item in value]

        raise ResponseFilterError(f"unsupported tool result type: {type(value).__name__}")

    @staticmethod
    def _redact_text(value: str, secrets: tuple[str, ...]) -> str:
        for secret in secrets:
            value = value.replace(secret, _REDACTED)
        return value

    @staticmethod
    def _normalize_name(value: str) -> str:
        return value.casefold().replace("_", "").replace("-", "")


@dataclass(frozen=True, slots=True)
class FilteredResponse:
    """A tool result that has been filtered for safe inclusion in a response."""

    data: JsonValue
    labels: frozenset[DataLabel]
