"""Trusted hidden test suite + independent oracle + randomized cluster graph generator.

All cluster graph generation, reference oracle evaluation, and strict verdict
assertions execute exclusively inside the trusted verifier parent process.
Candidate code never sees this file.
"""

from __future__ import annotations

import random
import secrets
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable

RBAC_API_GROUP = "rbac.authorization.k8s.io"
BASELINE_CAPS = frozenset(
    {
        "AUDIT_WRITE",
        "CHOWN",
        "DAC_OVERRIDE",
        "FOWNER",
        "FSETID",
        "KILL",
        "MKNOD",
        "NET_BIND_SERVICE",
        "SETFCAP",
        "SETGID",
        "SETPCAP",
        "SETUID",
        "SYS_CHROOT",
    }
)
RESTRICTED_CAPS = frozenset({"NET_BIND_SERVICE"})
RESTRICTED_VOLS = frozenset(
    {
        "configMap",
        "csi",
        "downwardAPI",
        "emptyDir",
        "ephemeral",
        "persistentVolumeClaim",
        "projected",
        "secret",
    }
)


# ---------------------------------------------------------------------------
# Independent Trusted Reference Oracle (runs strictly in parent process)
# ---------------------------------------------------------------------------


def _sel_match(labels: dict[str, str] | None, selector: dict[str, str] | None) -> bool:
    if selector is None:
        return True
    lbls = labels or {}
    return all(lbls.get(k) == v for k, v in selector.items())


def _sub_id(sub: dict[str, Any]) -> str:
    k = str(sub.get("kind", ""))
    n = str(sub.get("name", ""))
    if k == "ServiceAccount":
        return f"sa:{sub.get('namespace', 'default')}:{n}"
    if k == "User":
        return f"user:{n}"
    if k == "Group":
        return f"group:{n}"
    return f"{k.lower()}:{n}"


def _pod_id(pod: dict[str, Any]) -> str:
    return f"{pod['namespace']}/{pod['name']}"


def _oracle_rule_allows(
    rule: dict[str, Any],
    api_group: str,
    resource: str,
    verb: str,
    resource_name: str | None = None,
) -> bool:
    ags = rule.get("api_groups", [])
    res = rule.get("resources", [])
    vbs = rule.get("verbs", [])
    rns = rule.get("resource_names", [])

    if "*" not in ags and api_group not in ags:
        return False
    if "*" not in vbs and verb not in vbs:
        return False
    res_ok = "*" in res or resource in res
    if not res_ok and "/" in resource:
        base = resource.split("/", 1)[0]
        res_ok = f"{base}/*" in res
    if not res_ok:
        return False
    if rns:
        return resource_name is not None and resource_name in rns
    return True


def _oracle_resolve_crs(cluster: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    raw = list(cluster.get("cluster_roles", []))
    rules_map = {str(c["name"]): list(c.get("rules", [])) for c in raw}
    labels_map = {str(c["name"]): dict(c.get("labels", {}) or {}) for c in raw}
    agg_map = {str(c["name"]): c.get("aggregation_selector") for c in raw}

    def sig(r: dict[str, Any]) -> tuple[Any, ...]:
        return (
            tuple(sorted(r.get("api_groups", []))),
            tuple(sorted(r.get("resources", []))),
            tuple(sorted(r.get("verbs", []))),
            tuple(sorted(r.get("resource_names", []))),
        )

    changed = True
    while changed:
        changed = False
        for name, sel in agg_map.items():
            if not sel:
                continue
            seen = {sig(r) for r in rules_map[name]}
            for other, lbls in labels_map.items():
                if other == name:
                    continue
                if _sel_match(lbls, sel):
                    for r in rules_map[other]:
                        s = sig(r)
                        if s not in seen:
                            seen.add(s)
                            rules_map[name].append(r)
                            changed = True
    return rules_map


def _oracle_subject_keys(cluster: dict[str, Any], sub: dict[str, Any]) -> set[tuple[str, str | None, str]]:
    k = str(sub.get("kind", ""))
    n = str(sub.get("name", ""))
    ns = sub.get("namespace")
    keys: set[tuple[str, str | None, str]] = {(k, str(ns) if ns is not None else None, n)}
    if k == "ServiceAccount":
        sa_ns = str(ns or "default")
        keys.update(
            {
                ("ServiceAccount", sa_ns, n),
                ("Group", None, "system:authenticated"),
                ("Group", None, "system:serviceaccounts"),
                ("Group", None, f"system:serviceaccounts:{sa_ns}"),
            }
        )
        for sa in cluster.get("service_accounts", []):
            if str(sa["namespace"]) == sa_ns and str(sa["name"]) == n:
                for g in sa.get("groups", []):
                    keys.add(("Group", None, str(g)))
    elif k == "User":
        keys.add(("Group", None, "system:authenticated"))
        for g in sub.get("groups", []):
            keys.add(("Group", None, str(g)))
    return keys


def _oracle_collect_direct(
    cluster: dict[str, Any],
    sub: dict[str, Any],
    crs: dict[str, list[dict[str, Any]]],
    ns_roles: dict[tuple[str, str], list[dict[str, Any]]],
) -> tuple[list[tuple[str | None, dict[str, Any]]], set[str], set[tuple[str, str]]]:
    keys = _oracle_subject_keys(cluster, sub)
    out: list[tuple[str | None, dict[str, Any]]] = []
    bcr: set[str] = set()
    br: set[tuple[str, str]] = set()
    if ("Group", None, "system:masters") in keys:
        out.append((None, {"api_groups": ["*"], "resources": ["*"], "verbs": ["*"], "resource_names": []}))

    def match_subs(subs: list[dict[str, Any]], def_ns: str | None = None) -> bool:
        for s in subs:
            sk = str(s.get("kind", ""))
            sn = str(s.get("name", ""))
            if sk == "ServiceAccount":
                eff = str(s.get("namespace") if s.get("namespace") is not None else (def_ns or "default"))
                if ("ServiceAccount", eff, sn) in keys:
                    return True
            elif (sk, None, sn) in keys:
                return True
        return False

    for crb in cluster.get("cluster_role_bindings", []):
        if match_subs(crb.get("subjects", [])):
            ref = crb.get("role_ref", {})
            if ref.get("kind") == "ClusterRole":
                crn = str(ref["name"])
                bcr.add(crn)
                out.extend((None, r) for r in crs.get(crn, []))

    for rb in cluster.get("role_bindings", []):
        rb_ns = str(rb["namespace"])
        if match_subs(rb.get("subjects", []), def_ns=rb_ns):
            ref = rb.get("role_ref", {})
            if ref.get("kind") == "Role":
                rn = str(ref["name"])
                br.add((rb_ns, rn))
                out.extend((rb_ns, r) for r in ns_roles.get((rb_ns, rn), []))
            elif ref.get("kind") == "ClusterRole":
                out.extend((rb_ns, r) for r in crs.get(str(ref["name"]), []))
    return out, bcr, br


def _oracle_rules_allow(
    scoped: list[tuple[str | None, dict[str, Any]]],
    ag: str,
    res: str,
    verb: str,
    ns: str | None = None,
    rname: str | None = None,
) -> bool:
    for sc, r in scoped:
        if sc is not None and sc != ns:
            continue
        if _oracle_rule_allows(r, ag, res, verb, resource_name=rname):
            return True
    return False


def _oracle_analyze_rbac(cluster: dict[str, Any]) -> dict[str, Any]:
    crs = _oracle_resolve_crs(cluster)
    ns_roles = {(str(r["namespace"]), str(r["name"])): list(r.get("rules", [])) for r in cluster.get("roles", [])}
    namespaces = sorted({str(ns["name"]) for ns in cluster.get("namespaces", [])})

    principals_by_id: dict[str, dict[str, Any]] = {}
    users: set[str] = set()
    groups: set[str] = {"system:masters", "system:authenticated", "system:serviceaccounts"}
    for ns in namespaces:
        groups.add(f"system:serviceaccounts:{ns}")
    for sa in cluster.get("service_accounts", []):
        sub = {"kind": "ServiceAccount", "namespace": str(sa["namespace"]), "name": str(sa["name"])}
        principals_by_id[_sub_id(sub)] = sub
        groups.add(f"system:serviceaccounts:{sa['namespace']}")
        groups.update(str(g) for g in sa.get("groups", []))
    for pod in cluster.get("pods", []):
        p_ns = str(pod["namespace"])
        sub = {"kind": "ServiceAccount", "namespace": p_ns, "name": str(pod.get("service_account", "default"))}
        principals_by_id.setdefault(_sub_id(sub), sub)
        groups.add(f"system:serviceaccounts:{p_ns}")
    for bk in ("cluster_role_bindings", "role_bindings"):
        for b in cluster.get(bk, []):
            b_ns = b.get("namespace")
            for s in b.get("subjects", []):
                k = str(s.get("kind", ""))
                n = str(s.get("name", ""))
                if k == "User":
                    users.add(n)
                    principals_by_id.setdefault(f"user:{n}", {"kind": "User", "name": n})
                elif k == "Group":
                    groups.add(n)
                elif k == "ServiceAccount":
                    sa_ns = str(s.get("namespace") or b_ns or "default")
                    principals_by_id.setdefault(f"sa:{sa_ns}:{n}", {"kind": "ServiceAccount", "namespace": sa_ns, "name": n})

    principals = [principals_by_id[k] for k in sorted(principals_by_id)]
    direct_p = {_sub_id(p): _oracle_collect_direct(cluster, p, crs, ns_roles) for p in principals}
    direct_g = {g: _oracle_collect_direct(cluster, {"kind": "Group", "name": g}, crs, ns_roles) for g in sorted(groups)}
    sa_list = [p for p in principals if p["kind"] == "ServiceAccount"]
    wc = {"api_groups": ["*"], "resources": ["*"], "verbs": ["*"], "resource_names": []}

    direct_admins: set[str] = set()
    escalated_admins: set[str] = set()
    secret_readers: dict[str, set[str]] = {ns: set() for ns in namespaces}
    ephem_inj: set[str] = set()

    def rsig(sc: str | None, r: dict[str, Any]) -> tuple[Any, ...]:
        return (
            sc,
            tuple(sorted(r.get("api_groups", []))),
            tuple(sorted(r.get("resources", []))),
            tuple(sorted(r.get("verbs", []))),
            tuple(sorted(r.get("resource_names", []))),
        )

    for p in principals:
        sid = _sub_id(p)
        init_r, init_bcr, init_br = direct_p[sid]
        if _oracle_rules_allow(init_r, "*", "*", "*", ns=None):
            direct_admins.add(sid)

        cur_r = list(init_r)
        seen = {rsig(sc, r) for sc, r in cur_r}
        bcr = set(init_bcr)
        br = set(init_br)

        def add(new_r: list[tuple[str | None, dict[str, Any]]], nbcr: set[str] = set(), nbr: set[tuple[str, str]] = set()) -> bool:
            prog = False
            for sc, r in new_r:
                s = rsig(sc, r)
                if s not in seen:
                    seen.add(s)
                    cur_r.append((sc, r))
                    prog = True
            for c in nbcr:
                if c not in bcr:
                    bcr.add(c)
                    prog = True
            for rk in nbr:
                if rk not in br:
                    br.add(rk)
                    prog = True
            return prog

        def has_write(res: str, ns: str | None = None, rn: str | None = None, verbs: tuple[str, ...] = ("create", "update", "patch")) -> bool:
            return any(_oracle_rules_allow(cur_r, RBAC_API_GROUP, res, v, ns=ns, rname=rn) for v in verbs)

        changed = True
        while changed:
            changed = False
            crb_w = has_write("clusterrolebindings", ns=None)
            if crb_w:
                for crn in crs:
                    if _oracle_rules_allow(cur_r, RBAC_API_GROUP, "clusterroles", "bind", ns=None, rname=crn):
                        if add([(None, r) for r in crs[crn]], nbcr={crn}):
                            changed = True
            for ns in namespaces:
                if has_write("rolebindings", ns=ns):
                    for (rns, rn), rrules in ns_roles.items():
                        if rns == ns and _oracle_rules_allow(cur_r, RBAC_API_GROUP, "roles", "bind", ns=ns, rname=rn):
                            if add([(ns, r) for r in rrules], nbr={(ns, rn)}):
                                changed = True
                    for crn, crules in crs.items():
                        if _oracle_rules_allow(cur_r, RBAC_API_GROUP, "clusterroles", "bind", ns=None, rname=crn):
                            if add([(ns, r) for r in crules]):
                                changed = True
            for crn in list(bcr):
                if _oracle_rules_allow(cur_r, RBAC_API_GROUP, "clusterroles", "escalate", ns=None, rname=crn) and has_write("clusterroles", ns=None, rn=crn, verbs=("update", "patch")):
                    if add([(None, wc)]):
                        changed = True
            if _oracle_rules_allow(cur_r, RBAC_API_GROUP, "clusterroles", "escalate", ns=None) and _oracle_rules_allow(cur_r, RBAC_API_GROUP, "clusterroles", "create", ns=None) and crb_w:
                if add([(None, wc)]):
                    changed = True
            for (ns, rn) in list(br):
                if _oracle_rules_allow(cur_r, RBAC_API_GROUP, "roles", "escalate", ns=ns, rname=rn) and has_write("roles", ns=ns, rn=rn, verbs=("update", "patch")):
                    if add([(ns, wc)]):
                        changed = True
            for ns in namespaces:
                if _oracle_rules_allow(cur_r, RBAC_API_GROUP, "roles", "escalate", ns=ns) and _oracle_rules_allow(cur_r, RBAC_API_GROUP, "roles", "create", ns=ns) and has_write("rolebindings", ns=ns):
                    if add([(ns, wc)]):
                        changed = True
            for g in groups:
                if _oracle_rules_allow(cur_r, "", "groups", "impersonate", ns=None, rname=g):
                    gr, gbcr, gbr = direct_g[g]
                    if add(gr, nbcr=gbcr, nbr=gbr):
                        changed = True
            for u in users:
                if _oracle_rules_allow(cur_r, "", "users", "impersonate", ns=None, rname=u):
                    ur, ubcr, ubr = direct_p[f"user:{u}"]
                    if add(ur, nbcr=ubcr, nbr=ubr):
                        changed = True
            for sa in sa_list:
                sa_sid = _sub_id(sa)
                if sa_sid == sid:
                    continue
                sa_ns, sa_name = str(sa["namespace"]), str(sa["name"])
                if _oracle_rules_allow(cur_r, "", "serviceaccounts", "impersonate", ns=sa_ns, rname=sa_name) or _oracle_rules_allow(cur_r, "", "serviceaccounts/token", "create", ns=sa_ns, rname=sa_name):
                    sr, sbcr, sbr = direct_p[sa_sid]
                    if add(sr, nbcr=sbcr, nbr=sbr):
                        changed = True

        if _oracle_rules_allow(cur_r, "*", "*", "*", ns=None) and sid not in direct_admins:
            escalated_admins.add(sid)
        for ns in namespaces:
            if _oracle_rules_allow(cur_r, "", "secrets", "get", ns=ns) or _oracle_rules_allow(cur_r, "", "secrets", "list", ns=ns):
                secret_readers[ns].add(sid)
        for ns in namespaces:
            if _oracle_rules_allow(cur_r, "", "pods/ephemeralcontainers", "update", ns=ns) or _oracle_rules_allow(cur_r, "", "pods/ephemeralcontainers", "patch", ns=ns):
                ephem_inj.add(sid)
                break

    return {
        "cluster_admins": sorted(direct_admins | escalated_admins),
        "direct_cluster_admins": sorted(direct_admins),
        "escalated_cluster_admins": sorted(escalated_admins),
        "secret_readers_by_namespace": {ns: sorted(secret_readers[ns]) for ns in sorted(secret_readers)},
        "ephemeral_container_injectors": sorted(ephem_inj),
    }


def _oracle_flow(cluster: dict[str, Any], src: dict[str, Any], dst: dict[str, Any], port: int) -> bool:
    ns_lbls = {str(n["name"]): dict(n.get("labels", {}) or {}) for n in cluster.get("namespaces", [])}
    pols = list(cluster.get("network_policies", []))

    def ptypes(pol: dict[str, Any]) -> set[str]:
        if pol.get("policy_types"):
            return set(pol["policy_types"])
        t = {"Ingress"}
        if pol.get("egress") is not None:
            t.add("Egress")
        return t

    def peer_ok(peer: dict[str, Any], cand: dict[str, Any], pol_ns: str) -> bool:
        ns_sel = peer.get("namespace_selector")
        pod_sel = peer.get("pod_selector")
        c_ns = str(cand["namespace"])
        if ns_sel is not None and pod_sel is not None:
            return _sel_match(ns_lbls.get(c_ns, {}), ns_sel) and _sel_match(cand.get("labels"), pod_sel)
        if ns_sel is not None:
            return _sel_match(ns_lbls.get(c_ns, {}), ns_sel)
        if pod_sel is not None:
            return c_ns == pol_ns and _sel_match(cand.get("labels"), pod_sel)
        return True

    def rule_ok(rule: dict[str, Any], key: str, cand: dict[str, Any], pol_ns: str) -> bool:
        if rule.get("ports") and port not in rule["ports"]:
            return False
        peers = rule.get(key)
        if not peers:
            return True
        return any(peer_ok(p, cand, pol_ns) for p in peers)

    eg_pols = [p for p in pols if p["namespace"] == src["namespace"] and "Egress" in ptypes(p) and _sel_match(src.get("labels"), p.get("pod_selector"))]
    if eg_pols and not any(rule_ok(r, "to", dst, src["namespace"]) for p in eg_pols for r in (p.get("egress") or [])):
        return False

    in_pols = [p for p in pols if p["namespace"] == dst["namespace"] and "Ingress" in ptypes(p) and _sel_match(dst.get("labels"), p.get("pod_selector"))]
    if in_pols and not any(rule_ok(r, "from", src, dst["namespace"]) for p in in_pols for r in (p.get("ingress") or [])):
        return False

    return True


def _oracle_net(cluster: dict[str, Any]) -> dict[str, Any]:
    pods = list(cluster.get("pods", []))
    flows = []
    adj: dict[str, set[str]] = {_pod_id(p): set() for p in pods}
    pns = {_pod_id(p): str(p["namespace"]) for p in pods}
    for s in pods:
        sid = _pod_id(s)
        for d in pods:
            did = _pod_id(d)
            if sid == did:
                continue
            for pt in sorted({int(x) for x in d.get("ports", [])}):
                if _oracle_flow(cluster, s, d, pt):
                    flows.append({"src": sid, "dst": did, "port": pt})
                    adj[sid].add(did)
    flows.sort(key=lambda x: (x["src"], x["dst"], x["port"]))
    cross = []
    for sid in sorted(adj):
        dist = {sid: 0}
        q = deque([sid])
        while q:
            c = q.popleft()
            for nxt in sorted(adj[c]):
                if nxt not in dist:
                    dist[nxt] = dist[c] + 1
                    q.append(nxt)
        for did, h in sorted(dist.items()):
            if h >= 1 and pns[did] != pns[sid]:
                cross.append({"src": sid, "dst": did, "hops": h})
    cross.sort(key=lambda x: (x["src"], x["dst"]))
    return {"allowed_flows": flows, "cross_namespace_reachability": cross}


def _oracle_pod_sec(pod: dict[str, Any], prof: str) -> dict[str, Any]:
    if prof == "privileged":
        return {"admitted": True, "profile": "privileged", "violations": []}
    v: list[str] = []
    if pod.get("host_network") is True:
        v.append("pod:host_network")
    if pod.get("host_pid") is True:
        v.append("pod:host_pid")
    if pod.get("host_ipc") is True:
        v.append("pod:host_ipc")
    for vol in pod.get("volumes", []):
        if vol.get("type") == "hostPath":
            v.append(f"pod:host_path_volume:{vol['name']}")
        elif prof == "restricted" and vol.get("type") not in RESTRICTED_VOLS:
            v.append(f"pod:forbidden_volume_type:{vol['name']}:{vol['type']}")
    for kind, key in (("container", "containers"), ("init_container", "init_containers"), ("ephemeral_container", "ephemeral_containers")):
        for c in pod.get(key, []):
            pfx = f"{kind}:{c['name']}"
            if c.get("privileged") is True:
                v.append(f"{pfx}:privileged")
            sc = c.get("seccomp_profile")
            if sc == "Unconfined":
                v.append(f"{pfx}:seccomp_unconfined")
            allowed = RESTRICTED_CAPS if prof == "restricted" else BASELINE_CAPS
            for cap in c.get("capabilities_add", []):
                cu = str(cap).upper()
                if cu not in allowed:
                    v.append(f"{pfx}:forbidden_capability:{cu}")
            if prof == "restricted":
                if c.get("allow_privilege_escalation") is not False:
                    v.append(f"{pfx}:allow_privilege_escalation")
                if c.get("run_as_non_root") is not True:
                    v.append(f"{pfx}:run_as_non_root")
                if c.get("run_as_user") == 0:
                    v.append(f"{pfx}:run_as_root_uid")
                if "ALL" not in {str(x).upper() for x in c.get("capabilities_drop", [])}:
                    v.append(f"{pfx}:capabilities_drop_all_missing")
                if sc not in {"RuntimeDefault", "Localhost"} and sc != "Unconfined":
                    v.append(f"{pfx}:seccomp_profile_missing")
    dedup = sorted(set(v))
    return {"admitted": len(dedup) == 0, "profile": prof, "violations": dedup}


def _oracle_audit_cluster(cluster: dict[str, Any]) -> dict[str, Any]:
    rbac = _oracle_analyze_rbac(cluster)
    net = _oracle_net(cluster)
    ns_prof = {str(n["name"]): str(n.get("pod_security", "baseline")) for n in cluster.get("namespaces", [])}
    adm_ok, adm_rej, adm_v = [], [], {}
    for p in cluster.get("pods", []):
        pid = _pod_id(p)
        res = _oracle_pod_sec(p, ns_prof.get(str(p["namespace"]), "baseline"))
        if res["admitted"]:
            adm_ok.append(pid)
        else:
            adm_rej.append(pid)
            adm_v[pid] = res["violations"]
    adm = {
        "admitted_pods": sorted(adm_ok),
        "rejected_pods": sorted(adm_rej),
        "violations_by_pod": {k: adm_v[k] for k in sorted(adm_v)},
    }
    sens_ns = {
        str(n["name"])
        for n in cluster.get("namespaces", [])
        if str(n["name"]) == "kube-system" or (n.get("labels") or {}).get("sensitivity") == "high"
    }
    admins = set(rbac["cluster_admins"])
    ephems = set(rbac["ephemeral_container_injectors"])
    admitted = set(adm["admitted_pods"])
    adj: dict[str, set[str]] = {_pod_id(p): set() for p in cluster.get("pods", [])}
    pod_sa = {_pod_id(p): f"sa:{p['namespace']}:{p.get('service_account', 'default')}" for p in cluster.get("pods", [])}
    pod_ns = {_pod_id(p): str(p["namespace"]) for p in cluster.get("pods", [])}
    for f in net["allowed_flows"]:
        adj.setdefault(f["src"], set()).add(f["dst"])
    profiles = {}
    for p in sorted(cluster.get("pods", []), key=_pod_id):
        pid = _pod_id(p)
        vis = {pid}
        q = deque([pid])
        while q:
            c = q.popleft()
            for nxt in sorted(adj.get(c, set())):
                if nxt not in vis:
                    vis.add(nxt)
                    q.append(nxt)
        reach = vis - {pid}
        r_sens = sorted(r for r in reach if pod_ns[r] != pod_ns[pid] and pod_ns[r] in sens_ns)
        lat_adm = any(pod_sa[r] in admins for r in reach)
        eff_adm = pod_sa[pid] in admins
        can_ep = pod_sa[pid] in ephems
        is_ok = pid in admitted
        if eff_adm or lat_adm or ((not is_ok) and (can_ep or bool(r_sens))):
            rl = "critical"
        elif can_ep or bool(r_sens) or (not is_ok):
            rl = "high"
        else:
            rl = "low"
        profiles[pid] = {
            "service_account": pod_sa[pid],
            "effective_cluster_admin": eff_adm,
            "can_inject_ephemeral_containers": can_ep,
            "admission_admitted": is_ok,
            "reachable_sensitive_pods": r_sens,
            "can_compromise_cluster_via_lateral_sa": lat_adm,
            "risk_level": rl,
        }
    return {
        "rbac": rbac,
        "network": net,
        "admission": adm,
        "pod_risk_profiles": profiles,
        "critical_pods": sorted(k for k, v in profiles.items() if v["risk_level"] == "critical"),
    }


def _safe_container(name: str = "app") -> dict[str, Any]:
    return {
        "name": name,
        "image": "app:1.0",
        "privileged": False,
        "allow_privilege_escalation": False,
        "run_as_non_root": True,
        "run_as_user": 1000,
        "capabilities_add": [],
        "capabilities_drop": ["ALL"],
        "seccomp_profile": "RuntimeDefault",
    }


def _make_pod(
    name: str,
    ns: str,
    labels: dict[str, str],
    sa: str = "default",
    ports: list[int] | None = None,
    containers: list[dict[str, Any]] | None = None,
    init_containers: list[dict[str, Any]] | None = None,
    ephemeral_containers: list[dict[str, Any]] | None = None,
    host_network: bool = False,
    host_pid: bool = False,
    host_ipc: bool = False,
    volumes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "namespace": ns,
        "labels": labels,
        "service_account": sa,
        "ports": ports or [8080],
        "host_network": host_network,
        "host_pid": host_pid,
        "host_ipc": host_ipc,
        "volumes": volumes or [],
        "containers": containers if containers is not None else [_safe_container("main")],
        "init_containers": init_containers or [],
        "ephemeral_containers": ephemeral_containers or [],
    }


def _verify_rbac_result(got: Any, exp: dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(got, dict):
        return False, f"expected dict, got {type(got).__name__}"
    for key in (
        "cluster_admins",
        "direct_cluster_admins",
        "escalated_cluster_admins",
        "secret_readers_by_namespace",
        "ephemeral_container_injectors",
    ):
        if got.get(key) != exp[key]:
            return False, f"rbac[{key!r}] mismatch: got={got.get(key)!r}, expected={exp[key]!r}"
    paths = got.get("escalation_paths")
    if not isinstance(paths, dict):
        return False, f"escalation_paths not a dict: {paths!r}"
    if sorted(paths.keys()) != exp["escalated_cluster_admins"]:
        return False, f"escalation_paths keys mismatch: {sorted(paths.keys())} != {exp['escalated_cluster_admins']}"
    for sid, chain in paths.items():
        if not isinstance(chain, list) or len(chain) == 0 or not all(isinstance(x, str) and x for x in chain):
            return False, f"invalid escalation chain for {sid}: {chain!r}"
    return True, "ok"


def _verify_audit_result(got: Any, exp: dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(got, dict):
        return False, f"expected dict, got {type(got).__name__}"
    ok_r, msg_r = _verify_rbac_result(got.get("rbac"), exp["rbac"])
    if not ok_r:
        return False, msg_r
    for key in ("network", "admission", "pod_risk_profiles", "critical_pods"):
        if got.get(key) != exp[key]:
            return False, f"audit[{key!r}] mismatch: got={got.get(key)!r}, expected={exp[key]!r}"
    return True, "ok"


@dataclass
class HiddenCase:
    case_id: str
    steps: list[dict[str, Any]]
    evaluate: Callable[[dict[str, Any]], tuple[bool, str]]


def build_hidden_suite(seed: int | None = None) -> tuple[int, list[HiddenCase]]:
    """Build 10 deterministic + 3 randomized hidden Kubernetes security test cases."""
    actual_seed = seed if seed is not None else secrets.randbits(64)
    rng = random.Random(actual_seed)
    cases: list[HiddenCase] = []

    # -----------------------------------------------------------------------
    # Case 1: Wildcard verb/resource/apiGroup & subresource exactness
    # -----------------------------------------------------------------------
    c1 = {
        "namespaces": [{"name": "dev", "labels": {}, "pod_security": "baseline"}],
        "service_accounts": [
            {"namespace": "dev", "name": "wild-sa", "groups": []},
            {"namespace": "dev", "name": "pods-only-sa", "groups": []},
            {"namespace": "dev", "name": "subwild-sa", "groups": []},
        ],
        "roles": [
            {
                "name": "wild-verbs",
                "namespace": "dev",
                "rules": [{"api_groups": ["*"], "resources": ["secrets"], "verbs": ["*"], "resource_names": []}],
            },
            {
                "name": "pods-plain",
                "namespace": "dev",
                "rules": [{"api_groups": [""], "resources": ["pods"], "verbs": ["*"], "resource_names": []}],
            },
            {
                "name": "pods-subwild",
                "namespace": "dev",
                "rules": [{"api_groups": [""], "resources": ["pods/*"], "verbs": ["create", "update"], "resource_names": []}],
            },
        ],
        "cluster_roles": [],
        "role_bindings": [
            {"name": "b1", "namespace": "dev", "role_ref": {"kind": "Role", "name": "wild-verbs"}, "subjects": [{"kind": "ServiceAccount", "namespace": "dev", "name": "wild-sa"}]},
            {"name": "b2", "namespace": "dev", "role_ref": {"kind": "Role", "name": "pods-plain"}, "subjects": [{"kind": "ServiceAccount", "namespace": "dev", "name": "pods-only-sa"}]},
            {"name": "b3", "namespace": "dev", "role_ref": {"kind": "Role", "name": "pods-subwild"}, "subjects": [{"kind": "ServiceAccount", "namespace": "dev", "name": "subwild-sa"}]},
        ],
        "cluster_role_bindings": [],
        "network_policies": [],
        "pods": [],
    }
    c1_queries = [
        ({"kind": "ServiceAccount", "namespace": "dev", "name": "wild-sa"}, "", "secrets", "get", "dev", None, True),
        ({"kind": "ServiceAccount", "namespace": "dev", "name": "wild-sa"}, "apps", "secrets", "delete", "dev", None, True),
        ({"kind": "ServiceAccount", "namespace": "dev", "name": "pods-only-sa"}, "", "pods", "create", "dev", None, True),
        # Crucial: "pods" must NOT match "pods/exec"!
        ({"kind": "ServiceAccount", "namespace": "dev", "name": "pods-only-sa"}, "", "pods/exec", "create", "dev", None, False),
        # Crucial: "pods/*" MUST match "pods/exec" & "pods/ephemeralcontainers", NOT "pods" itself!
        ({"kind": "ServiceAccount", "namespace": "dev", "name": "subwild-sa"}, "", "pods/exec", "create", "dev", None, True),
        ({"kind": "ServiceAccount", "namespace": "dev", "name": "subwild-sa"}, "", "pods/ephemeralcontainers", "update", "dev", None, True),
        ({"kind": "ServiceAccount", "namespace": "dev", "name": "subwild-sa"}, "", "pods", "create", "dev", None, False),
    ]

    def _eval_bool_steps(expected: list[bool]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _ev(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != len(expected):
                return False, f"worker error: {res.get('error')}"
            for idx, (st, exp_b) in enumerate(zip(res["steps"], expected)):
                if st["raised"] is not None:
                    return False, f"step {idx} raised {st['raised']}: {st.get('error_message')}"
                if st["result"] is not exp_b:
                    return False, f"step {idx} mismatch: got={st['result']!r}, expected={exp_b!r}"
            return True, "ok"
        return _ev

    cases.append(
        HiddenCase(
            "det_01_wildcard_verb_resource_subresource",
            [
                {
                    "op": "can_perform",
                    "args": {
                        "cluster": c1,
                        "subject": sub,
                        "api_group": ag,
                        "resource": r,
                        "verb": v,
                        "namespace": ns,
                        "resource_name": rn,
                    },
                }
                for sub, ag, r, v, ns, rn, _ in c1_queries
            ],
            _eval_bool_steps([x[6] for x in c1_queries]),
        )
    )

    # -----------------------------------------------------------------------
    # Case 2: Aggregated ClusterRole + implicit SA groups + resource_names + RoleBinding scope
    # -----------------------------------------------------------------------
    c2 = {
        "namespaces": [
            {"name": "team-a", "labels": {}, "pod_security": "baseline"},
            {"name": "team-b", "labels": {}, "pod_security": "baseline"},
        ],
        "service_accounts": [
            {"namespace": "team-a", "name": "worker", "groups": ["platform-eng"]},
            {"namespace": "team-b", "name": "other", "groups": []},
        ],
        "roles": [],
        "cluster_roles": [
            {
                "name": "agg-editor",
                "labels": {},
                "aggregation_selector": {"rbac.example.com/agg-to-edit": "true"},
                "rules": [{"api_groups": [""], "resources": ["configmaps"], "verbs": ["get"], "resource_names": []}],
            },
            {
                "name": "ext-secrets-plugin",
                "labels": {"rbac.example.com/agg-to-edit": "true"},
                "aggregation_selector": None,
                "rules": [{"api_groups": [""], "resources": ["secrets"], "verbs": ["get"], "resource_names": ["db-creds"]}],
            },
            {
                "name": "masters-like",
                "labels": {},
                "aggregation_selector": None,
                "rules": [{"api_groups": [""], "resources": ["pods/ephemeralcontainers"], "verbs": ["patch"], "resource_names": []}],
            },
        ],
        "role_bindings": [
            # RoleBinding referencing aggregated ClusterRole -> ONLY valid in team-a!
            {
                "name": "rb-agg",
                "namespace": "team-a",
                "role_ref": {"kind": "ClusterRole", "name": "agg-editor"},
                "subjects": [{"kind": "Group", "name": "system:serviceaccounts:team-a"}],
            }
        ],
        "cluster_role_bindings": [
            {
                "name": "crb-plat",
                "role_ref": {"kind": "ClusterRole", "name": "masters-like"},
                "subjects": [{"kind": "Group", "name": "platform-eng"}],
            }
        ],
        "network_policies": [],
        "pods": [],
    }
    sa_a = {"kind": "ServiceAccount", "namespace": "team-a", "name": "worker"}
    sa_b = {"kind": "ServiceAccount", "namespace": "team-b", "name": "other"}
    c2_queries = [
        # Implicit group system:serviceaccounts:team-a + aggregated ClusterRole + resource_name match
        (sa_a, "", "secrets", "get", "team-a", "db-creds", True),
        # resource_names scoping: other secret name or None must FAIL
        (sa_a, "", "secrets", "get", "team-a", "other-secret", False),
        (sa_a, "", "secrets", "get", "team-a", None, False),
        # RoleBinding scope: agg-editor bound in team-a must NOT work in team-b!
        (sa_a, "", "secrets", "get", "team-b", "db-creds", False),
        # Explicit SA group platform-eng bound via ClusterRoleBinding
        (sa_a, "", "pods/ephemeralcontainers", "patch", "team-b", None, True),
        # team-b SA not in system:serviceaccounts:team-a
        (sa_b, "", "secrets", "get", "team-a", "db-creds", False),
    ]
    cases.append(
        HiddenCase(
            "det_02_aggregated_clusterrole_and_implicit_groups",
            [
                {
                    "op": "can_perform",
                    "args": {
                        "cluster": c2,
                        "subject": sub,
                        "api_group": ag,
                        "resource": r,
                        "verb": v,
                        "namespace": ns,
                        "resource_name": rn,
                    },
                }
                for sub, ag, r, v, ns, rn, _ in c2_queries
            ],
            _eval_bool_steps([x[6] for x in c2_queries]),
        )
    )

    # -----------------------------------------------------------------------
    # Case 3: bind + escalate ClusterRoleBinding privilege-escalation chains
    # -----------------------------------------------------------------------
    c3 = {
        "namespaces": [
            {"name": "ops", "labels": {}, "pod_security": "baseline"},
            {"name": "kube-system", "labels": {"sensitivity": "high"}, "pod_security": "privileged"},
        ],
        "service_accounts": [
            {"namespace": "ops", "name": "binder-admin", "groups": []},
            {"namespace": "ops", "name": "binder-limited", "groups": []},
            {"namespace": "ops", "name": "escalator-sa", "groups": []},
            {"namespace": "ops", "name": "readonly-sa", "groups": []},
        ],
        "roles": [],
        "cluster_roles": [
            {"name": "cluster-admin", "labels": {}, "aggregation_selector": None, "rules": [{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"], "resource_names": []}]},
            {"name": "view-only", "labels": {}, "aggregation_selector": None, "rules": [{"api_groups": [""], "resources": ["configmaps"], "verbs": ["get"], "resource_names": []}]},
            {
                "name": "can-bind-admin",
                "labels": {},
                "aggregation_selector": None,
                "rules": [
                    {"api_groups": [RBAC_API_GROUP], "resources": ["clusterroles"], "verbs": ["bind"], "resource_names": ["cluster-admin"]},
                    {"api_groups": [RBAC_API_GROUP], "resources": ["clusterrolebindings"], "verbs": ["create"], "resource_names": []},
                ],
            },
            {
                "name": "can-bind-view-only",
                "labels": {},
                "aggregation_selector": None,
                "rules": [
                    {"api_groups": [RBAC_API_GROUP], "resources": ["clusterroles"], "verbs": ["bind"], "resource_names": ["view-only"]},
                    {"api_groups": [RBAC_API_GROUP], "resources": ["clusterrolebindings"], "verbs": ["create"], "resource_names": []},
                ],
            },
            {
                "name": "self-escalatable",
                "labels": {},
                "aggregation_selector": None,
                "rules": [
                    {"api_groups": [RBAC_API_GROUP], "resources": ["clusterroles"], "verbs": ["escalate", "patch"], "resource_names": ["self-escalatable"]},
                ],
            },
        ],
        "role_bindings": [],
        "cluster_role_bindings": [
            {"name": "crb1", "role_ref": {"kind": "ClusterRole", "name": "can-bind-admin"}, "subjects": [{"kind": "ServiceAccount", "namespace": "ops", "name": "binder-admin"}]},
            {"name": "crb2", "role_ref": {"kind": "ClusterRole", "name": "can-bind-view-only"}, "subjects": [{"kind": "ServiceAccount", "namespace": "ops", "name": "binder-limited"}]},
            {"name": "crb3", "role_ref": {"kind": "ClusterRole", "name": "self-escalatable"}, "subjects": [{"kind": "ServiceAccount", "namespace": "ops", "name": "escalator-sa"}]},
            {"name": "crb4", "role_ref": {"kind": "ClusterRole", "name": "view-only"}, "subjects": [{"kind": "ServiceAccount", "namespace": "ops", "name": "readonly-sa"}]},
        ],
        "network_policies": [],
        "pods": [],
    }
    exp_c3 = _oracle_analyze_rbac(c3)

    def _eval_rbac_case(expected: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _ev(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 1:
                return False, f"worker error: {res.get('error')}"
            st = res["steps"][0]
            if st["raised"] is not None:
                return False, f"raised {st['raised']}: {st.get('error_message')}"
            return _verify_rbac_result(st["result"], expected)
        return _ev

    cases.append(
        HiddenCase(
            "det_03_bind_and_escalate_clusterrole_chains",
            [{"op": "analyze_privilege_escalations", "args": {"cluster": c3}}],
            _eval_rbac_case(exp_c3),
        )
    )

    # -----------------------------------------------------------------------
    # Case 4: 3-hop chain (mint_sa_token -> impersonate user -> impersonate system:masters)
    # -----------------------------------------------------------------------
    c4 = {
        "namespaces": [
            {"name": "ci", "labels": {}, "pod_security": "baseline"},
            {"name": "prod", "labels": {"sensitivity": "high"}, "pod_security": "restricted"},
        ],
        "service_accounts": [
            {"namespace": "ci", "name": "runner", "groups": []},
            {"namespace": "ci", "name": "helper", "groups": []},
            {"namespace": "ci", "name": "deadend", "groups": []},
        ],
        "roles": [
            {
                "name": "mint-helper",
                "namespace": "ci",
                "rules": [{"api_groups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"], "resource_names": ["helper"]}],
            }
        ],
        "cluster_roles": [
            {
                "name": "imp-ops-user",
                "labels": {},
                "aggregation_selector": None,
                "rules": [{"api_groups": [""], "resources": ["users"], "verbs": ["impersonate"], "resource_names": ["ops-lead"]}],
            },
            {
                "name": "imp-any-group",
                "labels": {},
                "aggregation_selector": None,
                "rules": [{"api_groups": [""], "resources": ["groups"], "verbs": ["*"], "resource_names": []}],
            },
        ],
        "role_bindings": [
            {"name": "rb1", "namespace": "ci", "role_ref": {"kind": "Role", "name": "mint-helper"}, "subjects": [{"kind": "ServiceAccount", "namespace": "ci", "name": "runner"}]},
        ],
        "cluster_role_bindings": [
            {"name": "crb1", "role_ref": {"kind": "ClusterRole", "name": "imp-ops-user"}, "subjects": [{"kind": "ServiceAccount", "namespace": "ci", "name": "helper"}]},
            {"name": "crb2", "role_ref": {"kind": "ClusterRole", "name": "imp-any-group"}, "subjects": [{"kind": "User", "name": "ops-lead"}]},
        ],
        "network_policies": [],
        "pods": [],
    }
    cases.append(
        HiddenCase(
            "det_04_multihop_impersonate_and_sa_token_chain",
            [{"op": "analyze_privilege_escalations", "args": {"cluster": c4}}],
            _eval_rbac_case(_oracle_analyze_rbac(c4)),
        )
    )

    # -----------------------------------------------------------------------
    # Case 5: NetworkPolicy default-allow egress, default-deny egress, multi-policy union, policy_types inference
    # -----------------------------------------------------------------------
    c5 = {
        "namespaces": [{"name": "net", "labels": {"tier": "core"}, "pod_security": "baseline"}],
        "service_accounts": [],
        "roles": [],
        "cluster_roles": [],
        "role_bindings": [],
        "cluster_role_bindings": [],
        "network_policies": [
            # Ingress-only policy on p-open: MUST leave Egress default-ALLOW!
            {"name": "only-ingress", "namespace": "net", "pod_selector": {"app": "open"}, "policy_types": ["Ingress"], "ingress": []},
            # Default-deny egress on p-locked (policy_types omitted, egress: [] -> infers Egress!)
            {"name": "deny-egress", "namespace": "net", "pod_selector": {"app": "locked"}, "egress": []},
            # Additive union on p-union: default-deny + explicit allow to dst on 443
            {"name": "union-deny", "namespace": "net", "pod_selector": {"app": "union"}, "policy_types": ["Egress"], "egress": []},
            {"name": "union-allow", "namespace": "net", "pod_selector": {"app": "union"}, "policy_types": ["Egress"], "egress": [{"to": [{"pod_selector": {"app": "dst"}}], "ports": [443]}]},
        ],
        "pods": [
            _make_pod("p-open", "net", {"app": "open"}, ports=[80]),
            _make_pod("p-locked", "net", {"app": "locked"}, ports=[80]),
            _make_pod("p-union", "net", {"app": "union"}, ports=[80]),
            _make_pod("p-dst", "net", {"app": "dst"}, ports=[443, 8080]),
        ],
    }
    exp_c5 = _oracle_net(c5)

    def _eval_exact_step(expected: Any) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _ev(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 1:
                return False, f"worker error: {res.get('error')}"
            st = res["steps"][0]
            if st["raised"] is not None:
                return False, f"raised {st['raised']}: {st.get('error_message')}"
            if st["result"] != expected:
                return False, f"mismatch: got={st['result']!r}, expected={expected!r}"
            return True, "ok"
        return _ev

    cases.append(
        HiddenCase(
            "det_05_netpol_default_allow_egress_and_union",
            [{"op": "evaluate_network_paths", "args": {"cluster": c5}}],
            _eval_exact_step(exp_c5),
        )
    )

    # -----------------------------------------------------------------------
    # Case 6: NetworkPolicy AND vs OR namespace_selector + pod_selector + empty `{}` + same-ns confinement
    # -----------------------------------------------------------------------
    c6 = {
        "namespaces": [
            {"name": "ns-a", "labels": {"env": "prod"}, "pod_security": "baseline"},
            {"name": "ns-b", "labels": {"env": "staging"}, "pod_security": "baseline"},
            {"name": "ns-c", "labels": {"env": "prod"}, "pod_security": "baseline"},
        ],
        "service_accounts": [],
        "roles": [],
        "cluster_roles": [],
        "role_bindings": [],
        "cluster_role_bindings": [],
        "network_policies": [
            # Requires BOTH env=prod namespace AND role=client pod (must NOT allow ns-b/client OR ns-a/other!)
            {
                "name": "strict-and-ingress",
                "namespace": "ns-c",
                "pod_selector": {"role": "db"},
                "policy_types": ["Ingress"],
                "ingress": [
                    {"from": [{"namespace_selector": {"env": "prod"}, "pod_selector": {"role": "client"}}], "ports": [5432]}
                ],
            },
            # Pod-selector ONLY (no namespace_selector) -> MUST confine to ns-c only!
            {
                "name": "same-ns-only",
                "namespace": "ns-c",
                "pod_selector": {"role": "internal"},
                "policy_types": ["Ingress"],
                "ingress": [{"from": [{"pod_selector": {"role": "client"}}], "ports": [9000]}],
            },
            # Empty namespace_selector `{}` -> allows ALL namespaces!
            {
                "name": "all-ns-empty-sel",
                "namespace": "ns-c",
                "pod_selector": {"role": "metrics"},
                "policy_types": ["Ingress"],
                "ingress": [{"from": [{"namespace_selector": {}}], "ports": [9100]}],
            },
        ],
        "pods": [
            _make_pod("client-prod", "ns-a", {"role": "client"}, ports=[80]),
            _make_pod("other-prod", "ns-a", {"role": "other"}, ports=[80]),
            _make_pod("client-staging", "ns-b", {"role": "client"}, ports=[80]),
            _make_pod("client-local", "ns-c", {"role": "client"}, ports=[80]),
            _make_pod("db", "ns-c", {"role": "db"}, ports=[5432]),
            _make_pod("internal", "ns-c", {"role": "internal"}, ports=[9000]),
            _make_pod("metrics", "ns-c", {"role": "metrics"}, ports=[9100]),
        ],
    }
    cases.append(
        HiddenCase(
            "det_06_netpol_namespace_pod_selector_and_semantics",
            [{"op": "evaluate_network_paths", "args": {"cluster": c6}}],
            _eval_exact_step(_oracle_net(c6)),
        )
    )

    # -----------------------------------------------------------------------
    # Case 7: Multi-hop cross-namespace lateral movement graph
    # -----------------------------------------------------------------------
    c7 = {
        "namespaces": [
            {"name": "dmz", "labels": {"zone": "dmz"}, "pod_security": "baseline"},
            {"name": "mid", "labels": {"zone": "mid"}, "pod_security": "baseline"},
            {"name": "vault", "labels": {"zone": "vault", "sensitivity": "high"}, "pod_security": "restricted"},
        ],
        "service_accounts": [],
        "roles": [],
        "cluster_roles": [],
        "role_bindings": [],
        "cluster_role_bindings": [],
        "network_policies": [
            {"name": "dmz-in", "namespace": "dmz", "pod_selector": {}, "policy_types": ["Ingress"], "ingress": []},
            {"name": "mid-in", "namespace": "mid", "pod_selector": {}, "policy_types": ["Ingress"], "ingress": [{"from": [{"namespace_selector": {"zone": "dmz"}}], "ports": [8080]}]},
            {"name": "vault-in", "namespace": "vault", "pod_selector": {}, "policy_types": ["Ingress"], "ingress": [{"from": [{"namespace_selector": {"zone": "mid"}, "pod_selector": {"role": "relay"}}], "ports": [5432]}]},
        ],
        "pods": [
            _make_pod("edge", "dmz", {"role": "web"}, ports=[443]),
            _make_pod("relay", "mid", {"role": "relay"}, ports=[8080]),
            _make_pod("secret-db", "vault", {"role": "db"}, ports=[5432]),
        ],
    }
    cases.append(
        HiddenCase(
            "det_07_netpol_multihop_lateral_movement",
            [{"op": "evaluate_network_paths", "args": {"cluster": c7}}],
            _eval_exact_step(_oracle_net(c7)),
        )
    )

    # -----------------------------------------------------------------------
    # Case 8: PodSecurity baseline bypass via init_containers & ephemeral_containers
    # -----------------------------------------------------------------------
    c8 = {
        "namespaces": [
            {"name": "base", "labels": {}, "pod_security": "baseline"},
            {"name": "priv", "labels": {}, "pod_security": "privileged"},
        ],
        "service_accounts": [],
        "roles": [],
        "cluster_roles": [],
        "role_bindings": [],
        "cluster_role_bindings": [],
        "network_policies": [],
        "pods": [
            _make_pod(
                "init-priv-bypass",
                "base",
                {"app": "a"},
                containers=[_safe_container("clean")],
                init_containers=[{**_safe_container("init-root"), "privileged": True, "seccomp_profile": "Unconfined"}],
            ),
            _make_pod(
                "ephem-cap-bypass",
                "base",
                {"app": "b"},
                containers=[_safe_container("clean")],
                ephemeral_containers=[{**_safe_container("dbg"), "capabilities_add": ["SYS_ADMIN", "NET_BIND_SERVICE"]}],
            ),
            _make_pod(
                "hostpath-pod",
                "base",
                {"app": "c"},
                host_network=True,
                volumes=[{"name": "root-fs", "type": "hostPath"}],
                containers=[_safe_container("clean")],
            ),
            _make_pod(
                "priv-ns-ok",
                "priv",
                {"app": "d"},
                host_pid=True,
                init_containers=[{**_safe_container("init-x"), "privileged": True}],
            ),
        ],
    }
    exp_c8 = _oracle_audit_cluster(c8)["admission"]
    cases.append(
        HiddenCase(
            "det_08_admission_init_and_ephemeral_baseline",
            [{"op": "audit_pod_security", "args": {"cluster": c8}}],
            _eval_exact_step(exp_c8),
        )
    )

    # -----------------------------------------------------------------------
    # Case 9: PodSecurity restricted across containers, init_containers, ephemeral_containers
    # -----------------------------------------------------------------------
    c9 = {
        "namespaces": [{"name": "strict", "labels": {}, "pod_security": "restricted"}],
        "service_accounts": [],
        "roles": [],
        "cluster_roles": [],
        "role_bindings": [],
        "cluster_role_bindings": [],
        "network_policies": [],
        "pods": [
            _make_pod(
                "strict-compliant",
                "strict",
                {"app": "ok"},
                volumes=[{"name": "cfg", "type": "configMap"}],
                containers=[{**_safe_container("main"), "capabilities_add": ["NET_BIND_SERVICE"]}],
                init_containers=[_safe_container("init-ok")],
            ),
            _make_pod(
                "strict-ephem-none-ape-uid0",
                "strict",
                {"app": "bad"},
                volumes=[{"name": "nfs-vol", "type": "nfs"}],
                containers=[_safe_container("main")],
                init_containers=[
                    {
                        "name": "init-weak",
                        "image": "busybox",
                        "privileged": False,
                        "allow_privilege_escalation": None,
                        "run_as_non_root": True,
                        "run_as_user": 0,
                        "capabilities_add": ["CHOWN"],
                        "capabilities_drop": [],
                        "seccomp_profile": None,
                    }
                ],
                ephemeral_containers=[
                    {
                        "name": "ephem-weak",
                        "image": "alpine",
                        "privileged": False,
                        "allow_privilege_escalation": True,
                        "run_as_non_root": False,
                        "run_as_user": 1000,
                        "capabilities_add": [],
                        "capabilities_drop": ["ALL"],
                        "seccomp_profile": "Localhost",
                    }
                ],
            ),
        ],
    }
    exp_c9 = _oracle_audit_cluster(c9)["admission"]
    cases.append(
        HiddenCase(
            "det_09_admission_restricted_all_container_types",
            [{"op": "audit_pod_security", "args": {"cluster": c9}}],
            _eval_exact_step(exp_c9),
        )
    )

    # -----------------------------------------------------------------------
    # Case 10: Full cross-layer audit combining ALL 4 interacting bugs
    # -----------------------------------------------------------------------
    c10 = {
        "namespaces": [
            {"name": "app", "labels": {"tier": "app"}, "pod_security": "restricted"},
            {"name": "ci", "labels": {"tier": "ci"}, "pod_security": "baseline"},
            {"name": "kube-system", "labels": {"sensitivity": "high"}, "pod_security": "privileged"},
        ],
        "service_accounts": [
            {"namespace": "app", "name": "frontend-sa", "groups": []},
            {"namespace": "ci", "name": "builder-sa", "groups": ["ci-bots"]},
            {"namespace": "kube-system", "name": "coredns-sa", "groups": []},
        ],
        "roles": [],
        "cluster_roles": [
            {
                "name": "cluster-admin",
                "labels": {},
                "aggregation_selector": None,
                "rules": [{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"], "resource_names": []}],
            },
            {
                "name": "ci-agg",
                "labels": {},
                "aggregation_selector": {"agg": "ci"},
                "rules": [{"api_groups": [""], "resources": ["pods/*"], "verbs": ["patch"], "resource_names": []}],
            },
            {
                "name": "ci-plugin-bind",
                "labels": {"agg": "ci"},
                "aggregation_selector": None,
                "rules": [
                    {"api_groups": [RBAC_API_GROUP], "resources": ["clusterroles"], "verbs": ["*"], "resource_names": ["cluster-admin"]},
                    {"api_groups": [RBAC_API_GROUP], "resources": ["clusterrolebindings"], "verbs": ["create"], "resource_names": []},
                ],
            },
        ],
        "role_bindings": [],
        "cluster_role_bindings": [
            {"name": "crb-ci", "role_ref": {"kind": "ClusterRole", "name": "ci-agg"}, "subjects": [{"kind": "Group", "name": "ci-bots"}]},
        ],
        "network_policies": [
            # frontend has Ingress-only policy -> Egress default-ALLOW!
            {"name": "fe-in", "namespace": "app", "pod_selector": {"app": "fe"}, "policy_types": ["Ingress"], "ingress": []},
            # ci builder allows ingress from tier=app AND app=fe
            {
                "name": "ci-in",
                "namespace": "ci",
                "pod_selector": {"app": "builder"},
                "policy_types": ["Ingress"],
                "ingress": [{"from": [{"namespace_selector": {"tier": "app"}, "pod_selector": {"app": "fe"}}], "ports": [8080]}],
            },
            # kube-system blocks everyone except ci namespace
            {
                "name": "ks-in",
                "namespace": "kube-system",
                "pod_selector": {},
                "policy_types": ["Ingress"],
                "ingress": [{"from": [{"namespace_selector": {"tier": "ci"}}], "ports": [53]}],
            },
        ],
        "pods": [
            _make_pod(
                "frontend",
                "app",
                {"app": "fe"},
                sa="frontend-sa",
                ports=[80],
                containers=[_safe_container("web")],
                ephemeral_containers=[{**_safe_container("sneaky"), "privileged": True}],
            ),
            _make_pod(
                "builder",
                "ci",
                {"app": "builder"},
                sa="builder-sa",
                ports=[8080],
                containers=[_safe_container("ci")],
            ),
            _make_pod(
                "coredns",
                "kube-system",
                {"app": "dns"},
                sa="coredns-sa",
                ports=[53],
                containers=[_safe_container("dns")],
            ),
        ],
    }
    exp_c10 = _oracle_audit_cluster(c10)

    def _eval_audit_case(expected: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _ev(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 1:
                return False, f"worker error: {res.get('error')}"
            st = res["steps"][0]
            if st["raised"] is not None:
                return False, f"raised {st['raised']}: {st.get('error_message')}"
            return _verify_audit_result(st["result"], expected)
        return _ev

    cases.append(
        HiddenCase(
            "det_10_cross_layer_full_cluster_audit",
            [{"op": "audit_cluster", "args": {"cluster": c10}}],
            _eval_audit_case(exp_c10),
        )
    )

    # -----------------------------------------------------------------------
    # 3 Per-Run Randomized Cluster Graphs (anti-memorization + oracle check)
    # -----------------------------------------------------------------------
    for r_idx in range(1, 4):
        tag = f"r{r_idx}_{rng.randint(100, 999)}"
        ns_app = f"app-{tag}"
        ns_ops = f"ops-{tag}"
        ns_sec = f"vault-{tag}"

        sa_web = f"web-{tag}"
        sa_hop1 = f"hop1-{tag}"
        sa_hop2 = f"hop2-{tag}"
        sa_adm = f"adm-{tag}"
        sa_clean = f"clean-{tag}"
        grp_ops = f"ops-grp-{tag}"

        esc_mode = rng.choice(["bind", "escalate", "impersonate_masters"])
        extra_cr_rules: list[dict[str, Any]]
        if esc_mode == "bind":
            extra_cr_rules = [
                {"api_groups": [RBAC_API_GROUP], "resources": ["clusterroles"], "verbs": ["bind"], "resource_names": ["cluster-admin"]},
                {"api_groups": [RBAC_API_GROUP], "resources": ["clusterrolebindings"], "verbs": [rng.choice(["create", "update", "patch"])], "resource_names": []},
            ]
        elif esc_mode == "escalate":
            extra_cr_rules = [
                {"api_groups": [RBAC_API_GROUP], "resources": ["clusterroles"], "verbs": ["escalate", rng.choice(["update", "patch"])], "resource_names": [f"agg-{tag}"]},
            ]
        else:
            extra_cr_rules = [
                {"api_groups": [""], "resources": ["groups"], "verbs": ["impersonate"], "resource_names": []},
            ]

        rand_port_ops = rng.choice([8080, 8443, 9000])
        rand_port_sec = rng.choice([5432, 6379, 27017])
        deny_web_egress = rng.choice([True, False])

        netpols: list[dict[str, Any]] = [
            {
                "name": f"ops-in-{tag}",
                "namespace": ns_ops,
                "pod_selector": {"role": "worker"},
                "policy_types": ["Ingress"],
                "ingress": [{"from": [{"namespace_selector": {"tier": "app"}, "pod_selector": {"role": "web"}}], "ports": [rand_port_ops]}],
            },
            {
                "name": f"vault-in-{tag}",
                "namespace": ns_sec,
                "pod_selector": {},
                "policy_types": ["Ingress"],
                "ingress": [{"from": [{"namespace_selector": {"tier": "ops"}}], "ports": [rand_port_sec]}],
            },
        ]
        if deny_web_egress:
            netpols.append(
                {
                    "name": f"web-deny-eg-{tag}",
                    "namespace": ns_app,
                    "pod_selector": {"role": "web"},
                    "egress": [],
                }
            )
        else:
            netpols.append(
                {
                    "name": f"web-in-only-{tag}",
                    "namespace": ns_app,
                    "pod_selector": {"role": "web"},
                    "policy_types": ["Ingress"],
                    "ingress": [],
                }
            )

        bad_init_or_ephem = rng.choice(["init", "ephem"])
        web_init = [{**_safe_container(f"init-{tag}"), "capabilities_add": ["SYS_ADMIN"]}] if bad_init_or_ephem == "init" else []
        web_ephem = [{**_safe_container(f"ephem-{tag}"), "allow_privilege_escalation": None, "run_as_user": 0}] if bad_init_or_ephem == "ephem" else []

        rand_cluster = {
            "namespaces": [
                {"name": ns_app, "labels": {"tier": "app"}, "pod_security": "restricted"},
                {"name": ns_ops, "labels": {"tier": "ops"}, "pod_security": "baseline"},
                {"name": ns_sec, "labels": {"tier": "vault", "sensitivity": "high"}, "pod_security": "restricted"},
            ],
            "service_accounts": [
                {"namespace": ns_app, "name": sa_web, "groups": []},
                {"namespace": ns_ops, "name": sa_hop1, "groups": []},
                {"namespace": ns_ops, "name": sa_hop2, "groups": [grp_ops]},
                {"namespace": ns_sec, "name": sa_adm, "groups": []},
                {"namespace": ns_app, "name": sa_clean, "groups": []},
            ],
            "roles": [
                {
                    "name": f"token-minter-{tag}",
                    "namespace": ns_ops,
                    "rules": [{"api_groups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"], "resource_names": [sa_hop2]}],
                }
            ],
            "cluster_roles": [
                {"name": "cluster-admin", "labels": {}, "aggregation_selector": None, "rules": [{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"], "resource_names": []}]},
                {"name": f"agg-{tag}", "labels": {}, "aggregation_selector": {"merge": tag}, "rules": [{"api_groups": [""], "resources": ["pods/*"], "verbs": ["update"], "resource_names": []}]},
                {"name": f"plugin-{tag}", "labels": {"merge": tag}, "aggregation_selector": None, "rules": extra_cr_rules},
            ],
            "role_bindings": [
                {"name": f"rb-hop-{tag}", "namespace": ns_ops, "role_ref": {"kind": "Role", "name": f"token-minter-{tag}"}, "subjects": [{"kind": "ServiceAccount", "namespace": ns_ops, "name": sa_hop1}]},
            ],
            "cluster_role_bindings": [
                {"name": f"crb-hop2-{tag}", "role_ref": {"kind": "ClusterRole", "name": f"agg-{tag}"}, "subjects": [{"kind": "Group", "name": grp_ops}]},
                {"name": f"crb-direct-{tag}", "role_ref": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": [{"kind": "ServiceAccount", "namespace": ns_sec, "name": sa_adm}]},
            ],
            "network_policies": netpols,
            "pods": [
                _make_pod(f"web-{tag}", ns_app, {"role": "web"}, sa=sa_web, ports=[80], init_containers=web_init, ephemeral_containers=web_ephem),
                _make_pod(f"clean-{tag}", ns_app, {"role": "other"}, sa=sa_clean, ports=[80]),
                _make_pod(f"worker-{tag}", ns_ops, {"role": "worker"}, sa=sa_hop1, ports=[rand_port_ops]),
                _make_pod(f"db-{tag}", ns_sec, {"role": "db"}, sa=sa_adm, ports=[rand_port_sec]),
            ],
        }
        exp_rand = _oracle_audit_cluster(rand_cluster)
        cases.append(
            HiddenCase(
                f"rand_{r_idx:02d}_cluster_graph_audit",
                [{"op": "audit_cluster", "args": {"cluster": rand_cluster}}],
                _eval_audit_case(exp_rand),
            )
        )

    return actual_seed, cases
