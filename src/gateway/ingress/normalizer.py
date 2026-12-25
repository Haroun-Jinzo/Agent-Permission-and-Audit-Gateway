from __future__ import annotations

import posixpath
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from gateway.canonical import CanonicalError, canonical_json
from gateway.decision.models import ToolCall, ToolManifest


class RequestNormalizationError(ValueError):
    """Raised when a tool request cannot be normalized safely."""


class _FrozenDict(dict[str, Any]):
    """A dict-compatible immutable mapping for adapter compatibility."""

    def __init__(self, values: Mapping[str, Any]) -> None:
        dict.__init__(self, values)

    def __setitem__(self, key: str, value: Any) -> None:
        raise TypeError("normalized request is immutable")

    def __delitem__(self, key: str) -> None:
        raise TypeError("normalized request is immutable")

    def clear(self) -> None:
        raise TypeError("normalized request is immutable")

    def pop(self, key: str, default: Any = None) -> Any:
        raise TypeError("normalized request is immutable")

    def popitem(self) -> tuple[str, Any]:
        raise TypeError("normalized request is immutable")

    def setdefault(self, key: str, default: Any = None) -> Any:
        raise TypeError("normalized request is immutable")

    def update(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("normalized request is immutable")

    def __ior__(self, other: Mapping[str, Any]) -> _FrozenDict:  # type: ignore[override,misc]
        raise TypeError("normalized request is immutable")


class _FrozenList(list[Any]):
    """A list-compatible immutable sequence for adapter compatibility."""

    def __setitem__(self, index: Any, value: Any) -> None:
        raise TypeError("normalized request is immutable")

    def __delitem__(self, index: Any) -> None:
        raise TypeError("normalized request is immutable")

    def append(self, value: Any) -> None:
        raise TypeError("normalized request is immutable")

    def clear(self) -> None:
        raise TypeError("normalized request is immutable")

    def extend(self, values: Any) -> None:
        raise TypeError("normalized request is immutable")

    def insert(self, index: int, value: Any) -> None:  # type: ignore[override]
        raise TypeError("normalized request is immutable")

    def pop(self, index: int = -1) -> Any:  # type: ignore[override]
        raise TypeError("normalized request is immutable")

    def remove(self, value: Any) -> None:
        raise TypeError("normalized request is immutable")

    def reverse(self) -> None:
        raise TypeError("normalized request is immutable")

    def sort(self, *, key: Any = None, reverse: bool = False) -> None:
        raise TypeError("normalized request is immutable")

    def __iadd__(self, values: Any) -> _FrozenList:  # type: ignore[misc]
        raise TypeError("normalized request is immutable")

    def __imul__(self, count: int) -> _FrozenList:  # type: ignore[override,misc]
        raise TypeError("normalized request is immutable")


@dataclass(frozen=True, slots=True)
class NormalizedRequest:
    call: ToolCall
    canonical_bytes: bytes
    derived_facts: _FrozenDict


FactExtractor = Callable[[ToolCall], Any]


class RequestNormalizer:
    def __init__(
        self,
        path_roots: Mapping[str, str] | None = None,
        fact_extractors: Mapping[str, FactExtractor] | None = None,
    ) -> None:
        self._path_roots = dict(path_roots or {})
        self._fact_extractors = dict(fact_extractors or {})

    def normalize(self, call: ToolCall, manifest: ToolManifest) -> NormalizedRequest:
        if call.tool != manifest.tool:
            raise RequestNormalizationError("tool call does not match manifest")

        try:
            arguments = self._copy_json(call.arguments)
            arguments = self._normalize_paths(
                arguments,
                manifest.argument_schema,
                tool=call.tool,
                location=(),
            )
            self._validate(arguments, manifest.argument_schema, path="arguments")

            frozen_arguments = self._freeze(arguments)
            normalized_call = ToolCall(
                agent_id=call.agent_id,
                task_id=call.task_id,
                tool=call.tool,
                arguments=frozen_arguments,
                approval_id=call.approval_id,
            )
            request_bytes = canonical_json(normalized_call.to_dict())

            derived: dict[str, Any] = {}
            for fact_name in manifest.derived_facts:
                extractor = self._fact_extractors.get(fact_name)
                if extractor is None:
                    raise RequestNormalizationError(
                        f"no extractor registered for derived fact {fact_name!r}"
                    )
                fact_value = self._freeze(self._copy_json(extractor(normalized_call)))
                canonical_json(fact_value)  # validate fact value is JSON-serializable
                derived[fact_name] = fact_value

            return NormalizedRequest(
                call=normalized_call,
                canonical_bytes=request_bytes,
                derived_facts=_FrozenDict(derived),
            )
        except CanonicalError as exc:
            raise RequestNormalizationError(
                "request contains values unsupported by canonical JSON"
            ) from exc

    def _normalize_paths(
        self, value: Any, schema: dict[str, Any], tool: str, location: tuple[str, ...]
    ) -> Any:
        if schema.get("format") == "path":
            if not isinstance(value, str):
                return value
            root_key = f"{tool}.{'.'.join(location)}"
            root = self._path_roots.get(root_key)
            if root is None:
                raise RequestNormalizationError(f"no path root configured for {root_key!r}")

            return self._normalize_path(value, root)

        value_type = schema.get("type")
        if value_type == "object" and isinstance(value, dict):
            properties = schema.get("properties", {})
            return {
                key: self._normalize_paths(
                    nested,
                    properties.get(key, {}),
                    tool=tool,
                    location=(*location, key),
                )
                if isinstance(properties.get(key, {}), dict)
                else nested
                for key, nested in value.items()
            }

        if value_type == "array" and isinstance(value, list):
            items_schema = schema.get("items", {})
            if isinstance(items_schema, dict):
                return [
                    self._normalize_paths(
                        nested,
                        items_schema,
                        tool=tool,
                        location=(*location, str(index)),
                    )
                    for index, nested in enumerate(value)
                ]

        return value

    @staticmethod
    def _normalize_path(value: str, root: str) -> str:
        if "\\" in value or "\x00" in value:
            raise RequestNormalizationError("path contains invalid characters")

        normalized_root = PurePosixPath(posixpath.normpath(root))
        normalized_path = PurePosixPath(posixpath.normpath(value))

        if not normalized_root.is_absolute() or not normalized_path.is_absolute():
            raise RequestNormalizationError("paths and configured roots must be absolute")
        if not normalized_path.is_relative_to(normalized_root):
            raise RequestNormalizationError("path escapes its configured root")
        if normalized_path == normalized_root:
            raise RequestNormalizationError("path must not be the same as the configured root")

        return str(normalized_path)

    def _validate(
        self,
        value: Any,
        schema: dict[str, Any],
        *,
        path: str,
    ) -> None:
        value_type = schema.get("type")

        if value_type == "object":
            if not isinstance(value, dict):
                raise RequestNormalizationError(f"{path} must be an object")

            properties = schema.get("properties", {})
            required = schema.get("required", [])
            if not isinstance(properties, dict) or not isinstance(required, list):
                raise RequestNormalizationError(f"{path} has an invalid object schema")

            missing = [key for key in required if key not in value]
            if missing:
                raise RequestNormalizationError(
                    f"{path} is missing required properties: {', '.join(missing)}"
                )

            if schema.get("additionalProperties", True) is False:
                unknown = set(value) - set(properties)
                if unknown:
                    raise RequestNormalizationError(
                        f"{path} has unknown fields: {', '.join(sorted(unknown))}"
                    )

            for key, nested in value.items():
                child_schema = properties.get(key)
                if child_schema is not None:
                    if not isinstance(child_schema, dict):
                        raise RequestNormalizationError(f"{path}.{key} has an invalid schema")
                    self._validate(nested, child_schema, path=f"{path}.{key}")
            return

        if value_type == "array":
            if not isinstance(value, list):
                raise RequestNormalizationError(f"{path} must be an array")
            if len(value) < schema.get("minItems", 0):
                raise RequestNormalizationError(f"{path} has too few items")
            if len(value) > schema.get("maxItems", len(value)):
                raise RequestNormalizationError(f"{path} has too many items")

            item_schema = schema.get("items")
            if item_schema is not None:
                if not isinstance(item_schema, dict):
                    raise RequestNormalizationError(f"{path} has an invalid items schema")
                for index, item in enumerate(value):
                    self._validate(item, item_schema, path=f"{path}[{index}]")
            return

        if value_type == "string":
            if not isinstance(value, str):
                raise RequestNormalizationError(f"{path} must be a string")
            if len(value) < schema.get("minLength", 0):
                raise RequestNormalizationError(f"{path} is too short")
            if len(value) > schema.get("maxLength", len(value)):
                raise RequestNormalizationError(f"{path} is too long")
            return

        if value_type in {"integer", "number"}:
            # Canonical JSON in this project excludes floats.
            if isinstance(value, bool) or not isinstance(value, int):
                raise RequestNormalizationError(f"{path} must be an integer")
            self._validate_numeric_bounds(value, schema, path)
            return

        if value_type == "boolean":
            if not isinstance(value, bool):
                raise RequestNormalizationError(f"{path} must be a boolean")
            return

        raise RequestNormalizationError(f"{path} uses unsupported schema type {value_type!r}")

    @staticmethod
    def _validate_numeric_bounds(
        value: int,
        schema: dict[str, Any],
        path: str,
    ) -> None:
        if value < schema.get("minimum", value):
            raise RequestNormalizationError(f"{path} is below its minimum")
        if value > schema.get("maximum", value):
            raise RequestNormalizationError(f"{path} exceeds its maximum")

    @classmethod
    def _copy_json(cls, value: Any) -> Any:
        if isinstance(value, dict):
            if not all(isinstance(key, str) for key in value):
                raise RequestNormalizationError("object keys must be strings")
            return {key: cls._copy_json(nested) for key, nested in value.items()}
        if isinstance(value, list):
            return [cls._copy_json(item) for item in value]
        if value is None or isinstance(value, (str, int, float, bool)):
            return value
        raise RequestNormalizationError("request contains an unsupported value")

    @classmethod
    def _freeze(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return _FrozenDict({key: cls._freeze(nested) for key, nested in value.items()})
        if isinstance(value, list):
            result = _FrozenList()
            list.extend(result, (cls._freeze(item) for item in value))
            return result
        return value
