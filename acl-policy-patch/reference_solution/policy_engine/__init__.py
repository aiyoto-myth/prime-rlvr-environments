"""Policy Engine: RBAC evaluator and tamper-evident audit logger."""

from policy_engine.audit import (
    GENESIS_HASH,
    append_audit_entry,
    canonical_json,
    compute_entry_hash,
    verify_audit_log,
)
from policy_engine.engine import evaluate_request, normalize_resource

__all__ = [
    "GENESIS_HASH",
    "append_audit_entry",
    "canonical_json",
    "compute_entry_hash",
    "evaluate_request",
    "normalize_resource",
    "verify_audit_log",
]
