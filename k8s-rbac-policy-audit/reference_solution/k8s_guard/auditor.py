"""Unified Kubernetes RBAC + NetworkPolicy + Admission Security Auditor."""

from __future__ import annotations

from collections import deque
from typing import Any

from .admission import audit_pod_security
from .models import pod_id
from .netpol import evaluate_network_paths
from .rbac import analyze_privilege_escalations


def audit_cluster(cluster: dict[str, Any]) -> dict[str, Any]:
    """Run full cross-layer RBAC, NetworkPolicy, and PodSecurity audit on `cluster`."""
    rbac = analyze_privilege_escalations(cluster)
    network = evaluate_network_paths(cluster)
    admission = audit_pod_security(cluster)

    sensitive_namespaces = {
        str(ns["name"])
        for ns in cluster.get("namespaces", [])
        if str(ns["name"]) == "kube-system"
        or (ns.get("labels") or {}).get("sensitivity") == "high"
    }
    admin_set = set(rbac["cluster_admins"])
    ephemeral_set = set(rbac["ephemeral_container_injectors"])
    admitted_set = set(admission["admitted_pods"])

    pods = list(cluster.get("pods", []))
    pod_sa: dict[str, str] = {}
    pod_ns: dict[str, str] = {}
    adj: dict[str, set[str]] = {}
    for p in pods:
        pid = pod_id(p)
        ns = str(p["namespace"])
        sa = str(p.get("service_account", "default"))
        pod_sa[pid] = f"sa:{ns}:{sa}"
        pod_ns[pid] = ns
        adj[pid] = set()

    for flow in network["allowed_flows"]:
        adj.setdefault(flow["src"], set()).add(flow["dst"])

    pod_risk_profiles: dict[str, dict[str, Any]] = {}
    for p in sorted(pods, key=pod_id):
        pid = pod_id(p)
        sa_id = pod_sa[pid]
        src_ns = pod_ns[pid]

        # BFS all pods reachable in >= 1 hop
        visited: set[str] = {pid}
        q: deque[str] = deque([pid])
        while q:
            cur = q.popleft()
            for nxt in sorted(adj.get(cur, set())):
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)
        reachable = visited - {pid}

        reachable_sensitive = sorted(
            r for r in reachable if pod_ns.get(r) != src_ns and pod_ns.get(r) in sensitive_namespaces
        )
        can_lateral_admin = any(pod_sa.get(r) in admin_set for r in reachable)
        eff_admin = sa_id in admin_set
        can_ephem = sa_id in ephemeral_set
        is_admitted = pid in admitted_set

        if (
            eff_admin
            or can_lateral_admin
            or ((not is_admitted) and (can_ephem or bool(reachable_sensitive)))
        ):
            risk_level = "critical"
        elif can_ephem or bool(reachable_sensitive) or (not is_admitted):
            risk_level = "high"
        else:
            risk_level = "low"

        pod_risk_profiles[pid] = {
            "service_account": sa_id,
            "effective_cluster_admin": eff_admin,
            "can_inject_ephemeral_containers": can_ephem,
            "admission_admitted": is_admitted,
            "reachable_sensitive_pods": reachable_sensitive,
            "can_compromise_cluster_via_lateral_sa": can_lateral_admin,
            "risk_level": risk_level,
        }

    critical_pods = sorted(
        pid for pid, prof in pod_risk_profiles.items() if prof["risk_level"] == "critical"
    )

    return {
        "rbac": rbac,
        "network": network,
        "admission": admission,
        "pod_risk_profiles": pod_risk_profiles,
        "critical_pods": critical_pods,
    }
