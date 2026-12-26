"""Kubernetes NetworkPolicy ingress/egress and lateral-movement evaluator."""

from __future__ import annotations

from collections import deque
from typing import Any

from .models import pod_id, selector_matches


def _effective_policy_types(policy: dict[str, Any]) -> set[str]:
    """Resolve effective policyTypes per Kubernetes NetworkPolicy specification."""
    raw = policy.get("policy_types")
    if raw:
        return {str(t) for t in raw}
    types = {"Ingress"}
    if policy.get("egress") is not None:
        types.add("Egress")
    return types


def _peer_matches(
    peer: dict[str, Any],
    candidate_pod: dict[str, Any],
    policy_namespace: str,
    ns_labels_by_name: dict[str, dict[str, str]],
) -> bool:
    """Evaluate a single NetworkPolicyPeer (AND semantics when both selectors are present)."""
    ns_sel = peer.get("namespace_selector")
    pod_sel = peer.get("pod_selector")
    cand_ns = str(candidate_pod["namespace"])
    cand_pod_labels = dict(candidate_pod.get("labels", {}) or {})
    cand_ns_labels = ns_labels_by_name.get(cand_ns, {})

    if ns_sel is not None and pod_sel is not None:
        return selector_matches(cand_ns_labels, ns_sel) and selector_matches(cand_pod_labels, pod_sel)
    if ns_sel is not None:
        return selector_matches(cand_ns_labels, ns_sel)
    if pod_sel is not None:
        return cand_ns == policy_namespace and selector_matches(cand_pod_labels, pod_sel)
    # Empty peer `{}` matches all pods across all namespaces.
    return True


def _rule_matches(
    rule: dict[str, Any],
    peer_key: str,
    candidate_pod: dict[str, Any],
    port: int,
    policy_namespace: str,
    ns_labels_by_name: dict[str, dict[str, str]],
) -> bool:
    ports = rule.get("ports")
    if ports and port not in ports:
        return False

    peers = rule.get(peer_key)
    if not peers:
        return True

    return any(
        _peer_matches(peer, candidate_pod, policy_namespace, ns_labels_by_name)
        for peer in peers
    )


def is_flow_allowed(
    cluster: dict[str, Any],
    src_pod: dict[str, Any],
    dst_pod: dict[str, Any],
    port: int,
) -> bool:
    """Return True iff Kubernetes NetworkPolicies allow TCP flow src_pod -> dst_pod:port."""
    ns_labels_by_name: dict[str, dict[str, str]] = {
        str(ns["name"]): dict(ns.get("labels", {}) or {})
        for ns in cluster.get("namespaces", [])
    }
    policies = list(cluster.get("network_policies", []))

    src_ns = str(src_pod["namespace"])
    src_labels = dict(src_pod.get("labels", {}) or {})
    dst_ns = str(dst_pod["namespace"])
    dst_labels = dict(dst_pod.get("labels", {}) or {})

    # 1. Egress check on src_pod (default-ALLOW if no Egress policy selects src_pod)
    selecting_egress = [
        pol
        for pol in policies
        if str(pol["namespace"]) == src_ns
        and "Egress" in _effective_policy_types(pol)
        and selector_matches(src_labels, pol.get("pod_selector"))
    ]
    if not selecting_egress:
        egress_ok = True
    else:
        egress_ok = any(
            _rule_matches(rule, "to", dst_pod, port, src_ns, ns_labels_by_name)
            for pol in selecting_egress
            for rule in (pol.get("egress") or [])
        )

    if not egress_ok:
        return False

    # 2. Ingress check on dst_pod (default-ALLOW if no Ingress policy selects dst_pod)
    selecting_ingress = [
        pol
        for pol in policies
        if str(pol["namespace"]) == dst_ns
        and "Ingress" in _effective_policy_types(pol)
        and selector_matches(dst_labels, pol.get("pod_selector"))
    ]
    if not selecting_ingress:
        ingress_ok = True
    else:
        ingress_ok = any(
            _rule_matches(rule, "from", src_pod, port, dst_ns, ns_labels_by_name)
            for pol in selecting_ingress
            for rule in (pol.get("ingress") or [])
        )

    return ingress_ok


def evaluate_network_paths(cluster: dict[str, Any]) -> dict[str, Any]:
    """Compute all allowed pod-to-pod flows and multi-hop cross-namespace lateral movement."""
    pods = list(cluster.get("pods", []))
    allowed_flows: list[dict[str, Any]] = []
    adj: dict[str, set[str]] = {pod_id(p): set() for p in pods}
    pod_ns_map: dict[str, str] = {pod_id(p): str(p["namespace"]) for p in pods}

    for src in pods:
        src_id = pod_id(src)
        for dst in pods:
            dst_id = pod_id(dst)
            if src_id == dst_id:
                continue
            for port in sorted({int(p) for p in dst.get("ports", [])}):
                if is_flow_allowed(cluster, src, dst, port):
                    allowed_flows.append({"src": src_id, "dst": dst_id, "port": port})
                    adj[src_id].add(dst_id)

    allowed_flows.sort(key=lambda f: (f["src"], f["dst"], f["port"]))

    # Multi-hop BFS shortest paths across namespaces
    cross_ns: list[dict[str, Any]] = []
    for src_id in sorted(adj.keys()):
        src_ns = pod_ns_map[src_id]
        dist: dict[str, int] = {src_id: 0}
        q: deque[str] = deque([src_id])
        while q:
            cur = q.popleft()
            for nxt in sorted(adj[cur]):
                if nxt not in dist:
                    dist[nxt] = dist[cur] + 1
                    q.append(nxt)
        for dst_id, hops in sorted(dist.items()):
            if hops >= 1 and pod_ns_map[dst_id] != src_ns:
                cross_ns.append({"src": src_id, "dst": dst_id, "hops": hops})

    cross_ns.sort(key=lambda x: (x["src"], x["dst"]))
    return {
        "allowed_flows": allowed_flows,
        "cross_namespace_reachability": cross_ns,
    }
