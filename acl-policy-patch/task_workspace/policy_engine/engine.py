"""RBAC policy evaluation engine (contains intentional bugs for RLVR debugging)."""

from __future__ import annotations

import fnmatch
from typing import Any


def normalize_resource(resource: str) -> str:
    """Normalize a resource path (BUGGY: does not resolve '..' or collapse slashes)."""
    if not isinstance(resource, str) or not resource.strip():
        raise ValueError("Empty resource path")
    return resource.strip("/")


def _matches_when(when: dict[str, Any] | None, context: dict[str, Any]) -> bool:
    if not when:
        return True
    for key, expected in when.items():
        if key not in context:
            return False
        # BUG: loose equality allows True == 1 / False == 0
        if context[key] != expected:
            return False
    return True


def _collect_roles(policy: dict[str, Any], start_roles: list[str], context: dict[str, Any]) -> list[str]:
    """Expand inherited roles (BUGGY: no cycle guard, ignores conditional edges)."""
    roles_map = policy.get("roles", {})
    collected: list[str] = []

    def dfs(role_name: str) -> None:
        if role_name not in roles_map:
            return
        collected.append(role_name)
        for parent in roles_map[role_name].get("inherits", []):
            if isinstance(parent, dict):
                parent_name = parent.get("role")
                # BUG: ignores parent.get("when") condition
                if parent_name:
                    dfs(parent_name)
            elif isinstance(parent, str):
                dfs(parent)

    for r in start_roles:
        dfs(r)
    return collected


def evaluate_request(
    policy: dict[str, Any],
    subject_roles: list[str],
    action: str,
    resource: str,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate an RBAC access request (BUGGY: early-returns allow before checking denies)."""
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
            # BUG: immediately returns on first matching allow, ignoring later deny rules!
            if effect == "allow":
                return {
                    "allowed": True,
                    "decision": "allow",
                    "matched_rule": rule_id,
                    "normalized_resource": norm_resource,
                }
            if effect == "deny":
                return {
                    "allowed": False,
                    "decision": "deny",
                    "matched_rule": rule_id,
                    "normalized_resource": norm_resource,
                }

    return {
        "allowed": False,
        "decision": "deny",
        "matched_rule": None,
        "normalized_resource": norm_resource,
    }
