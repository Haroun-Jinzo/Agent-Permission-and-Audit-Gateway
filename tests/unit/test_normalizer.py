import pytest

from gateway.decision.models import ToolCall, ToolManifest
from gateway.ingress.normalizer import (
    RequestNormalizationError,
    RequestNormalizer,
)


def make_manifest() -> ToolManifest:
    return ToolManifest(
        tool="read_file",
        version=1,
        argument_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "format": "path",
                    "minLength": 1,
                    "maxLength": 512,
                },
                "options": {
                    "type": "object",
                    "properties": {
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 10,
                        }
                    },
                    "required": ["limit"],
                    "additionalProperties": False,
                },
            },
            "required": ["path", "options"],
            "additionalProperties": False,
        },
        derived_facts=["path_length"],
    )


def make_call(arguments: dict) -> ToolCall:
    return ToolCall(
        agent_id="test-agent",
        task_id="test-task",
        tool="read_file",
        arguments=arguments,
    )


def test_validates_arguments_and_rejects_unknown_fields() -> None:
    normalizer = RequestNormalizer(path_roots={"read_file.path": "/data/shared"})

    with pytest.raises(RequestNormalizationError, match="unknown fields"):
        normalizer.normalize(
            make_call(
                {
                    "path": "/data/shared/file.txt",
                    "options": {"limit": 2},
                    "extra": True,
                }
            ),
            make_manifest(),
        )


def test_path_is_normalized_and_cannot_escape_root() -> None:
    normalizer = RequestNormalizer(path_roots={"read_file.path": "/data/shared"})

    result = normalizer.normalize(
        make_call(
            {
                "path": "/data/shared/reports/../summary.txt",
                "options": {"limit": 2},
            }
        ),
        make_manifest_without_facts(),
    )
    assert result.call.arguments["path"] == "/data/shared/summary.txt"

    with pytest.raises(RequestNormalizationError, match="escapes"):
        normalizer.normalize(
            make_call(
                {
                    "path": "/data/shared/../../etc/passwd",
                    "options": {"limit": 2},
                }
            ),
            make_manifest_without_facts(),
        )


def test_canonical_bytes_are_stable_and_call_arguments_are_immutable() -> None:
    normalizer = RequestNormalizer(path_roots={"read_file.path": "/data/shared"})
    manifest = make_manifest_without_facts()

    first = normalizer.normalize(
        make_call(
            {
                "path": "/data/shared/file.txt",
                "options": {"limit": 2},
            }
        ),
        manifest,
    )
    second = normalizer.normalize(
        make_call(
            {
                "options": {"limit": 2},
                "path": "/data/shared/file.txt",
            }
        ),
        manifest,
    )

    assert first.canonical_bytes == second.canonical_bytes

    with pytest.raises(TypeError, match="immutable"):
        first.call.arguments["path"] = "/data/shared/changed.txt"

    with pytest.raises(TypeError, match="immutable"):
        first.call.arguments["options"]["limit"] = 3


def test_computes_manifest_declared_derived_facts() -> None:
    normalizer = RequestNormalizer(
        path_roots={"read_file.path": "/data/shared"},
        fact_extractors={
            "path_length": lambda call: len(call.arguments["path"]),
        },
    )

    result = normalizer.normalize(
        make_call(
            {
                "path": "/data/shared/file.txt",
                "options": {"limit": 2},
            }
        ),
        make_manifest(),
    )

    assert result.derived_facts["path_length"] == len("/data/shared/file.txt")


def make_manifest_without_facts() -> ToolManifest:
    manifest = make_manifest()
    return ToolManifest(
        tool=manifest.tool,
        version=manifest.version,
        argument_schema=manifest.argument_schema,
        derived_facts=[],
    )
