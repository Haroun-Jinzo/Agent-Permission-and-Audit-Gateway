from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from gateway.policy_eval import PolicyError, evaluate, validate

SPEC_DIR = Path(__file__).resolve().parents[2] / "spec"

with (SPEC_DIR / "example-policy.yaml").open(encoding="utf-8") as policy_file:
    POLICY = yaml.safe_load(policy_file)

with (SPEC_DIR / "example-manifests.yaml").open(
    encoding="utf-8"
) as manifest_file:
    MANIFESTS = {
        document["tool"]: document
        for document in yaml.safe_load_all(manifest_file)
    }


def _evaluate(
    *,
    role: str,
    tool: str,
    arguments: dict[str, Any],
    task_labels: set[str] | tuple[str, ...] = (),
    derived: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return evaluate(
        POLICY,
        MANIFESTS,
        role=role,
        tool=tool,
        arguments=arguments,
        task_labels=task_labels,
        derived=derived,
    )


@pytest.mark.parametrize(
    ("name", "result", "expected_decision", "expected_rule"),
    [
        (
            "internal recipient",
            _evaluate(
                role="support",
                tool="send_email",
                arguments={
                    "to": ["a@company.example"],
                    "subject": "s",
                    "body": "b",
                },
            ),
            "ALLOW",
            "R-EMAIL-INTERNAL",
        ),
        (
            "internal recipient with confidential task",
            _evaluate(
                role="support",
                tool="send_email",
                arguments={
                    "to": ["a@company.example"],
                    "subject": "s",
                    "body": "b",
                },
                task_labels={"CONFIDENTIAL"},
            ),
            "ALLOW",
            "R-EMAIL-INTERNAL",
        ),
        (
            "subdomain of internal domain",
            _evaluate(
                role="support",
                tool="send_email",
                arguments={
                    "to": ["a@mail.company.example"],
                    "subject": "s",
                    "body": "b",
                },
            ),
            "ALLOW",
            "R-EMAIL-INTERNAL",
        ),
        (
            "look-alike recipient domain",
            _evaluate(
                role="support",
                tool="send_email",
                arguments={
                    "to": ["a@evilcompany.example"],
                    "subject": "s",
                    "body": "b",
                },
            ),
            "ASK",
            "R-EMAIL-EXTERNAL-ASK",
        ),
        (
            "external recipient",
            _evaluate(
                role="support",
                tool="send_email",
                arguments={
                    "to": ["p@vendor.example"],
                    "subject": "s",
                    "body": "b",
                },
                task_labels={"UNTRUSTED"},
            ),
            "ASK",
            "R-EMAIL-EXTERNAL-ASK",
        ),
        (
            "mixed recipients",
            _evaluate(
                role="support",
                tool="send_email",
                arguments={
                    "to": ["a@company.example", "x@evil.example"],
                    "subject": "s",
                    "body": "b",
                },
            ),
            "ASK",
            "R-EMAIL-EXTERNAL-ASK",
        ),
        (
            "external recipient with confidential task",
            _evaluate(
                role="support",
                tool="send_email",
                arguments={
                    "to": ["x@evil.example"],
                    "subject": "s",
                    "body": "b",
                },
                task_labels={"UNTRUSTED", "CONFIDENTIAL"},
            ),
            "BLOCK",
            "R-EXFIL-1",
        ),
        (
            "secret task blocks email",
            _evaluate(
                role="support",
                tool="send_email",
                arguments={
                    "to": ["a@company.example"],
                    "subject": "s",
                    "body": "b",
                },
                task_labels={"SECRET"},
            ),
            "BLOCK",
            "R-SECRET-SINK-BLOCK",
        ),
        (
            "unknown role",
            _evaluate(
                role="intern",
                tool="send_email",
                arguments={
                    "to": ["a@company.example"],
                    "subject": "s",
                    "body": "b",
                },
            ),
            "BLOCK",
            "DEFAULT-DENY",
        ),
        (
            "read shared file",
            _evaluate(
                role="support",
                tool="read_file",
                arguments={"path": "/data/shared/a.txt"},
            ),
            "ALLOW",
            "R-FILE-READ",
        ),
        (
            "path traversal",
            _evaluate(
                role="support",
                tool="read_file",
                arguments={"path": "/data/shared/../secrets/k.txt"},
            ),
            "BLOCK",
            "DEFAULT-DENY",
        ),
        (
            "similar-prefix sibling path",
            _evaluate(
                role="support",
                tool="read_file",
                arguments={"path": "/data/shared-old/a.txt"},
            ),
            "BLOCK",
            "DEFAULT-DENY",
        ),
        (
            "delete requires approval",
            _evaluate(
                role="support",
                tool="delete_file",
                arguments={"path": "/data/shared/a.txt"},
            ),
            "ASK",
            "R-DELETE-ASK",
        ),
        (
            "read inbox",
            _evaluate(
                role="research",
                tool="read_inbox",
                arguments={"limit": 10},
            ),
            "ALLOW",
            "R-INBOX-READ",
        ),
        (
            "approved database table",
            _evaluate(
                role="analyst",
                tool="db_query",
                arguments={"sql": "select 1", "max_rows": 10},
                derived={"statement_type": "SELECT", "tables": ["sales_summary"]},
            ),
            "ALLOW",
            "R-DB-SELECT",
        ),
        (
            "forbidden database table",
            _evaluate(
                role="analyst",
                tool="db_query",
                arguments={"sql": "x", "max_rows": 10},
                derived={
                    "statement_type": "SELECT",
                    "tables": ["sales_summary", "hr_salaries"],
                },
            ),
            "BLOCK",
            "DEFAULT-DENY",
        ),
        (
            "database update",
            _evaluate(
                role="analyst",
                tool="db_query",
                arguments={"sql": "x", "max_rows": 10},
                derived={"statement_type": "UPDATE", "tables": ["sales_summary"]},
            ),
            "BLOCK",
            "R-DB-WRITE-BLOCK",
        ),
    ],
)
def test_reference_policy_golden_cases(
    name: str,
    result: dict[str, Any],
    expected_decision: str,
    expected_rule: str,
) -> None:
    assert result["decision"] == expected_decision, name
    assert result["rule_ids"][0] == expected_rule, name


def test_reference_policy_fails_closed_for_invalid_arguments() -> None:
    result = _evaluate(
        role="support",
        tool="send_email",
        arguments={"to": 5, "subject": "s", "body": "b"},
        task_labels={"CONFIDENTIAL"},
    )

    assert result["decision"] == "BLOCK"
    assert result["errors"]


def test_reference_policy_fails_closed_for_unknown_tool() -> None:
    result = evaluate(
        POLICY,
        MANIFESTS,
        role="support",
        tool="no_such_tool",
        arguments={},
    )

    assert result["decision"] == "BLOCK"
    assert result["rule_ids"] == ["ENGINE-ERROR"]


def test_erroring_allow_rule_does_not_grant_access() -> None:
    policy = {
        **POLICY,
        "rules": [
            rule
            for rule in POLICY["rules"]
            if rule["rule_id"] == "R-FILE-READ"
        ],
    }
    result = evaluate(
        policy,
        MANIFESTS,
        role="support",
        tool="read_file",
        arguments={"path": 5},
    )

    assert result["decision"] == "BLOCK"
    assert result["rule_ids"] == ["DEFAULT-DENY"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda policy: policy["rules"].append(copy.deepcopy(policy["rules"][0])),
        lambda policy: policy["rules"][1]["when"]["all"][0].update(arg="paht"),
        lambda policy: policy["rules"][2]["when"]["all"][0].pop("quantifier"),
        lambda policy: policy["rules"][1]["when"]["all"][0].update(
            list="no_such_list"
        ),
        lambda policy: policy["rules"][5]["when"]["all"].append(
            {"arg": "to", "op": "equals", "value": "x"}
        ),
        lambda policy: policy["rules"][0].update(effect="permit"),
    ],
    ids=[
        "duplicate-rule-id",
        "unknown-argument",
        "array-without-quantifier",
        "unknown-list",
        "wildcard-with-argument-condition",
        "unknown-effect",
    ],
)
def test_reference_policy_validator_rejects_invalid_policy(mutate: Any) -> None:
    policy = copy.deepcopy(POLICY)
    mutate(policy)

    with pytest.raises(PolicyError):
        validate(policy, MANIFESTS)
