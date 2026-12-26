"""Kubernetes RBAC evaluator (unpatched — contains wildcard/aggregation and escalation bugs)."""

from __future__ import annotations

from typing import Any

from .models import subject_id

RBAC_API_GROUP = "rbac.authorization.k8s.io"


def _rule_allows(
    rule: dict[str, Any],
    api_group: str,
    resource: str,
    verb: str,
    resource_name: str | None = None,
) -> bool:
    api_groups = list(rule.get("api_groups", []))
    resources = list(rule.get("resources", []))
    verbs = list(rule.get("verbs", []))
    res_names = list(rule.get("resource_names", []))
    if res_names and resource_name is not None and resource_name not in res_names:
        return False
    return (api_group in api_groups) and (resource in resources) and (verb in verbs)


def _resolve_cluster_roles(cluster: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    return {
        str(cr["name"]): list(cr.get("rules", []))
        for cr in cluster.get("cluster_roles", [])
    }


def _resolve_namespaced_roles(cluster: dict[str, Any]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    out: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for role in cluster.get("roles", []):
        out[(str(role["namespace"]), str(role["name"]))] = list(role.get("rules", []))
    return out


def _effective_subject_keys(cluster: dict[str, Any], subject: dict[str, Any]) -> set[tuple[str, str | None, str]]:
    kind = str(subject.get("kind", ""))
    name = str(subject.get("name", ""))
    ns = subject.get("namespace")
    if kind == "ServiceAccount":
        return {("ServiceAccount", str(ns or "default"), name)}
    return {(kind, None, name)}


def _binding_matches_keys(
    subjects: list[dict[str, Any]],
    keys: set[tuple[str, str | None, str]],
    default_ns: str | None = None,
) -> bool:
    for sub in subjects:
        kind = str(sub.get("kind", ""))
        name = str(sub.get("name", ""))
        sub_ns = sub.get("namespace")
        if kind == "ServiceAccount":
            eff_ns = str(sub_ns if sub_ns is not None else (default_ns or "default"))
            if ("ServiceAccount", eff_ns, name) in keys:
                return True
        else:
            if (kind, None, name) in keys:
                return True
    return False


def _collect_direct_scoped_rules(
    cluster: dict[str, Any],
    subject: dict[str, Any],
    cluster_roles: dict[str, list[dict[str, Any]]],
    ns_roles: dict[tuple[str, str], list[dict[str, Any]]],
) -> list[tuple[str | None, dict[str, Any]]]:
    keys = _effective_subject_keys(cluster, subject)
    scoped_rules: list[tuple[str | None, dict[str, Any]]] = []

    for crb in cluster.get("cluster_role_bindings", []):
        if _binding_matches_keys(list(crb.get("subjects", [])), keys):
            ref = crb.get("role_ref", {})
            if ref.get("kind") == "ClusterRole":
                cr_name = str(ref.get("name", ""))
                for r in cluster_roles.get(cr_name, []):
                    scoped_rules.append((None, r))

    for rb in cluster.get("role_bindings", []):
        rb_ns = str(rb["namespace"])
        if _binding_matches_keys(list(rb.get("subjects", [])), keys, default_ns=rb_ns):
            ref = rb.get("role_ref", {})
            ref_kind = str(ref.get("kind", ""))
            ref_name = str(ref.get("name", ""))
            if ref_kind == "Role":
                for r in ns_roles.get((rb_ns, ref_name), []):
                    scoped_rules.append((rb_ns, r))
            elif ref_kind == "ClusterRole":
                for r in cluster_roles.get(ref_name, []):
                    scoped_rules.append((rb_ns, r))

    return scoped_rules


def _rules_allow(
    scoped_rules: list[tuple[str | None, dict[str, Any]]],
    api_group: str,
    resource: str,
    verb: str,
    namespace: str | None = None,
    resource_name: str | None = None,
) -> bool:
    for scope_ns, rule in scoped_rules:
        if scope_ns is not None and scope_ns != namespace:
            continue
        if _rule_allows(rule, api_group, resource, verb, resource_name=resource_name):
            return True
    return False


def can_perform(
    cluster: dict[str, Any],
    subject: dict[str, Any],
    api_group: str,
    resource: str,
    verb: str,
    namespace: str | None = None,
    resource_name: str | None = None,
) -> bool:
    """Evaluate direct (0-hop) Kubernetes RBAC authorization for `subject`."""
    cluster_roles = _resolve_cluster_roles(cluster)
    ns_roles = _resolve_namespaced_roles(cluster)
    scoped_rules = _collect_direct_scoped_rules(cluster, subject, cluster_roles, ns_roles)
    return _rules_allow(
        scoped_rules,
        api_group=api_group,
        resource=resource,
        verb=verb,
        namespace=namespace,
        resource_name=resource_name,
    )


def _all_declared_principals(cluster: dict[str, Any]) -> list[dict[str, Any]]:
    principals_by_id: dict[str, dict[str, Any]] = {}
    for sa in cluster.get("service_accounts", []):
        sub = {
            "kind": "ServiceAccount",
            "namespace": str(sa["namespace"]),
            "name": str(sa["name"]),
        }
        principals_by_id[subject_id(sub)] = sub
    for pod in cluster.get("pods", []):
        p_ns = str(pod.get("namespace", "default"))
        p_sa = str(pod.get("service_account", "default"))
        sa_sub = {"kind": "ServiceAccount", "namespace": p_ns, "name": p_sa}
        principals_by_id.setdefault(subject_id(sa_sub), sa_sub)
    for binding_key in ("cluster_role_bindings", "role_bindings"):
        for b in cluster.get(binding_key, []):
            b_ns = b.get("namespace")
            for sub in b.get("subjects", []):
                kind = str(sub.get("kind", ""))
                name = str(sub.get("name", ""))
                if kind == "User":
                    u_sub = {"kind": "User", "name": name}
                    principals_by_id.setdefault(subject_id(u_sub), u_sub)
                elif kind == "ServiceAccount":
                    sa_ns = str(sub.get("namespace") or b_ns or "default")
                    sa_sub = {"kind": "ServiceAccount", "namespace": sa_ns, "name": name}
                    principals_by_id.setdefault(subject_id(sa_sub), sa_sub)
    return [principals_by_id[k] for k in sorted(principals_by_id)]


def analyze_privilege_escalations(cluster: dict[str, Any]) -> dict[str, Any]:
    """Compute RBAC privilege-escalation analysis across cluster principals."""
    cluster_roles = _resolve_cluster_roles(cluster)
    ns_roles = _resolve_namespaced_roles(cluster)
    namespaces = sorted({str(ns["name"]) for ns in cluster.get("namespaces", [])})
    principals = _all_declared_principals(cluster)

    direct_cluster_admins: list[str] = []
    secret_readers_by_ns: dict[str, set[str]] = {ns: set() for ns in namespaces}
    ephemeral_injectors: set[str] = set()

    for p in principals:
        sid = subject_id(p)
        scoped = _collect_direct_scoped_rules(cluster, p, cluster_roles, ns_roles)
        if _rules_allow(scoped, "*", "*", "*", namespace=None):
            direct_cluster_admins.append(sid)

        for ns in namespaces:
            if _rules_allow(scoped, "", "secrets", "get", namespace=ns) or _rules_allow(
                scoped, "", "secrets", "list", namespace=ns
            ):
                secret_readers_by_ns[ns].add(sid)

        for ns in namespaces:
            if _rules_allow(scoped, "", "pods/ephemeralcontainers", "update", namespace=ns) or _rules_allow(
                scoped, "", "pods/ephemeralcontainers", "patch", namespace=ns
            ):
                ephemeral_injectors.add(sid)
                break

    admins = sorted(set(direct_cluster_admins))
    return {
        "cluster_admins": admins,
        "direct_cluster_admins": admins,
        "escalated_cluster_admins": [],
        "escalation_paths": {},
        "secret_readers_by_namespace": {
            ns: sorted(secret_readers_by_ns[ns]) for ns in sorted(secret_readers_by_ns)
        },
        "ephemeral_container_injectors": sorted(ephemeral_injectors),
    }
