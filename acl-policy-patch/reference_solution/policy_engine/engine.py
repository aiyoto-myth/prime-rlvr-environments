"""Reference fixed RBAC policy evaluation engine."""

from __future__ import annotations

import fnmatch
from collections import deque
from typing import Any


def normalize_resource(resource: str) -> str:
    """Strictly normalize a POSIX-style resource path and block root escape."""
    if not isinstance(resource, str) or not resource.strip():
        raise ValueError("Empty resource path")

    parts: list[str] = []
    for seg in resource.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if not parts:
                raise ValueError("Resource path escapes root")
            parts.pop()
        else:
            parts.append(seg)

    if not parts:
        raise ValueError("Empty resource path")
    return "/".join(parts)


def _matches_when(when: dict[str, Any] | None, context: dict[str, Any]) -> bool:
    if not when:
        return True
    for key, expected in when.items():
        if key not in context:
            return False
        actual = context[key]
        if type(actual) is not type(expected) or actual != expected:
            return False
    return True


def _collect_roles(
    policy: dict[str, Any],
    start_roles: list[str],
    context: dict[str, Any],
) -> list[str]:
    """Expand activated roles safely over cycles and conditional diamond DAGs."""
    roles_map = policy.get("roles", {})
    activated: list[str] = []
    visited: set[str] = set()
    queue: deque[str] = deque()

    for role_name in start_roles:
        if isinstance(role_name, str) and role_name in roles_map and role_name not in visited:
            visited.add(role_name)
            queue.append(role_name)

    while queue:
        current = queue.popleft()
        activated.append(current)
        role_def = roles_map.get(current, {})
        for parent in role_def.get("inherits", []):
            parent_name: str | None = None
            when_clause: dict[str, Any] | None = None
            if isinstance(parent, str):
                parent_name = parent
            elif isinstance(parent, dict):
                parent_name = parent.get("role")
                when_clause = parent.get("when")
            if not parent_name or parent_name not in roles_map:
                continue
            if not _matches_when(when_clause, context):
                continue
            if parent_name not in visited:
                visited.add(parent_name)
                queue.append(parent_name)

    return activated


def evaluate_request(
    policy: dict[str, Any],
    subject_roles: list[str],
    action: str,
    resource: str,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate an RBAC request with canonical normalization and explicit-deny precedence."""
    ctx = context or {}
    try:
        norm_resource = normalize_resource(resource)
    except ValueError:
        return {
            "allowed": False,
            "decision": "deny",
            "matched_rule": "invalid_path",
            "normalized_resource": "",
        }

    roles_map = policy.get("roles", {})
    active_roles = _collect_roles(policy, subject_roles, ctx)

    first_allow: str | None = None
    first_deny: str | None = None

    for role_name in active_roles:
        role_def = roles_map.get(role_name, {})
        for rule in role_def.get("rules", []):
            rule_action = rule.get("action", "")
            rule_resource = rule.get("resource", "")
            if rule_action != "*" and rule_action != action:
                continue
            if not fnmatch.fnmatchcase(norm_resource, rule_resource):
                continue
            if not _matches_when(rule.get("when"), ctx):
                continue

            rule_id = rule.get("id") or f"{role_name}:{rule_resource}"
            effect = rule.get("effect")
            if effect == "deny" and first_deny is None:
                first_deny = rule_id
            elif effect == "allow" and first_allow is None:
                first_allow = rule_id

    if first_deny is not None:
        return {
            "allowed": False,
            "decision": "deny",
            "matched_rule": first_deny,
            "normalized_resource": norm_resource,
        }
    if first_allow is not None:
        return {
            "allowed": True,
            "decision": "allow",
            "matched_rule": first_allow,
            "normalized_resource": norm_resource,
        }

    return {
        "allowed": False,
        "decision": "deny",
        "matched_rule": None,
        "normalized_resource": norm_resource,
    }
