"""`k8s_guard` — Deterministic Kubernetes RBAC, NetworkPolicy & Admission Security Evaluator."""

from __future__ import annotations

from .admission import (
    BASELINE_ALLOWED_CAPS,
    RESTRICTED_ALLOWED_CAPS,
    RESTRICTED_VOLUME_TYPES,
    audit_pod_security,
    evaluate_pod_security,
)
from .auditor import audit_cluster
from .models import pod_id, selector_matches, subject_id
from .netpol import evaluate_network_paths, is_flow_allowed
from .rbac import analyze_privilege_escalations, can_perform

__all__ = [
    "BASELINE_ALLOWED_CAPS",
    "RESTRICTED_ALLOWED_CAPS",
    "RESTRICTED_VOLUME_TYPES",
    "analyze_privilege_escalations",
    "audit_cluster",
    "audit_pod_security",
    "can_perform",
    "evaluate_network_paths",
    "evaluate_pod_security",
    "is_flow_allowed",
    "pod_id",
    "selector_matches",
    "subject_id",
]
