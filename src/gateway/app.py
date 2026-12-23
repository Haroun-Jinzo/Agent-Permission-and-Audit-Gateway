from __future__ import annotations

from pathlib import Path

from gateway.core.pipeline import Pipeline
from gateway.decision.approvals import ApprovalManager
from gateway.decision.policy_engine import PolicyEngine
from gateway.decision.taint import TaintTracker
from gateway.evidence.audit import AuditWriter
from gateway.execution.adapters.registry import AdapterRegistry
from gateway.execution.broker import CredentialBroker
from gateway.execution.runner import build_request_normalizer
from gateway.ingress.authenticator import Authenticator
from gateway.ingress.rate_limiter import RateLimiter
from gateway.ingress.service import IngressService


def build_execution_service(
    *,
    db_path: str | Path,
    policy_engine: PolicyEngine,
    registry: AdapterRegistry,
    credential_broker: CredentialBroker,
) -> Pipeline:
    return Pipeline(
        policy_engine=policy_engine,
        registry=registry,
        credential_broker=credential_broker,
        normalizer=build_request_normalizer(),
        taint_tracker=TaintTracker(db_path),
        approval_manager=ApprovalManager(db_path),
        audit_writer_factory=lambda agent_id: AuditWriter(Path(db_path), agent_id),
    )


def build_ingress_service(
    *,
    db_path: str | Path,
    policy_engine: PolicyEngine,
    registry: AdapterRegistry,
    credential_broker: CredentialBroker,
) -> IngressService:
    return IngressService(
        authenticator=Authenticator(db_path),
        rate_limiter=RateLimiter(),
        execution_service=build_execution_service(
            db_path=db_path,
            policy_engine=policy_engine,
            registry=registry,
            credential_broker=credential_broker,
        ),
    )
