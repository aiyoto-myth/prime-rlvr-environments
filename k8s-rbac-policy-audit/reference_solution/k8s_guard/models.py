"""Canonical identifiers and label-selector helpers for `k8s_guard`."""

from __future__ import annotations

from typing import Any


def subject_id(subject: dict[str, Any]) -> str:
    """Return canonical string identifier for an RBAC subject."""
    kind = str(subject.get("kind", ""))
    name = str(subject.get("name", ""))
    if kind == "ServiceAccount":
        ns = str(subject.get("namespace", "default"))
        return f"sa:{ns}:{name}"
    if kind == "User":
        return f"user:{name}"
    if kind == "Group":
        return f"group:{name}"
    return f"{kind.lower()}:{name}"


def pod_id(pod: dict[str, Any]) -> str:
    """Return canonical '<namespace>/<name>' identifier for a pod."""
    return f"{pod['namespace']}/{pod['name']}"


def selector_matches(labels: dict[str, str] | None, selector: dict[str, str] | None) -> bool:
    """Return True iff `labels` satisfies every key=value pair in `selector`.

    An empty selector `{}` matches every label dictionary (standard Kubernetes semantics).
    """
    if selector is None:
        return True
    lbls = labels or {}
    for k, v in selector.items():
        if lbls.get(k) != v:
            return False
    return True
