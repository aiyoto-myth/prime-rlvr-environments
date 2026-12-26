"""Kubernetes RBAC evaluator with wildcard inheritance, aggregation, and escalation chains."""

from __future__ import annotations

from typing import Any

from .models import selector_matches, subject_id

RBAC_API_GROUP = "rbac.authorization.k8s.io"


def _match_api_group(rule_groups: list[str], api_group: str) -> bool:
    return "*" in rule_groups or api_group in rule_groups


def _match_verb(rule_verbs: list[str], verb: str) -> bool:
    return "*" in rule_verbs or verb in rule_verbs


def _match_resource(rule_resources: list[str], resource: str) -> bool:
    if "*" in rule_resources or resource in rule_resources:
        return True
    if "/" in resource:
        base = resource.split("/", 1)[0]
        if f"{base}/*" in rule_resources:
            return True
    return False


def _match_resource_name(rule_resource_names: list[str], resource_name: str | None) -> bool:
    if not rule_resource_names:
        return True
    if resource_name is None:
        return False
    return resource_name in rule_resource_names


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
    return (
        _match_api_group(api_groups, api_group)
        and _match_resource(resources, resource)
        and _match_verb(verbs, verb)
        and _match_resource_name(res_names, resource_name)
    )


def _resolve_cluster_roles(cluster: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Resolve all ClusterRoles including Kubernetes `aggregation_selector` inheritance."""
    raw_roles = list(cluster.get("cluster_roles", []))
    rules_by_name: dict[str, list[dict[str, Any]]] = {
        str(cr["name"]): list(cr.get("rules", [])) for cr in raw_roles
    }
    labels_by_name: dict[str, dict[str, str]] = {
        str(cr["name"]): dict(cr.get("labels", {}) or {}) for cr in raw_roles
    }
    agg_by_name: dict[str, dict[str, str] | None] = {
        str(cr["name"]): cr.get("aggregation_selector") for cr in raw_roles
    }

    # Fixed-point aggregation so multi-level ClusterRole aggregation resolves cleanly.
    changed = True
    while changed:
        changed = False
        for cr_name, agg_sel in agg_by_name.items():
            if not agg_sel:
                continue
            current = rules_by_name[cr_name]
            seen = {
                (
                    tuple(sorted(r.get("api_groups", []))),
                    tuple(sorted(r.get("resources", []))),
                    tuple(sorted(r.get("verbs", []))),
                    tuple(sorted(r.get("resource_names", []))),
                )
                for r in current
            }
            for other_name, other_labels in labels_by_name.items():
                if other_name == cr_name:
                    continue
                if selector_matches(other_labels, agg_sel):
                    for r in rules_by_name[other_name]:
                        sig = (
                            tuple(sorted(r.get("api_groups", []))),
                            tuple(sorted(r.get("resources", []))),
                            tuple(sorted(r.get("verbs", []))),
                            tuple(sorted(r.get("resource_names", []))),
                        )
                        if sig not in seen:
                            seen.add(sig)
                            current.append(r)
                            changed = True

    return rules_by_name


def _resolve_namespaced_roles(cluster: dict[str, Any]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    out: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for role in cluster.get("roles", []):
        out[(str(role["namespace"]), str(role["name"]))] = list(role.get("rules", []))
    return out


def _effective_subject_keys(cluster: dict[str, Any], subject: dict[str, Any]) -> set[tuple[str, str | None, str]]:
    """Return all (kind, namespace, name) principal keys matched by `subject`."""
    kind = str(subject.get("kind", ""))
    name = str(subject.get("name", ""))
    ns = subject.get("namespace")

    keys: set[tuple[str, str | None, str]] = {(kind, str(ns) if ns is not None else None, name)}
    if kind == "ServiceAccount":
        sa_ns = str(ns or "default")
        keys.add(("ServiceAccount", sa_ns, name))
        keys.add(("Group", None, "system:authenticated"))
        keys.add(("Group", None, "system:serviceaccounts"))
        keys.add(("Group", None, f"system:serviceaccounts:{sa_ns}"))
        for sa in cluster.get("service_accounts", []):
            if str(sa.get("namespace")) == sa_ns and str(sa.get("name")) == name:
                for g in sa.get("groups", []):
                    keys.add(("Group", None, str(g)))
    elif kind == "User":
        keys.add(("Group", None, "system:authenticated"))
        for g in subject.get("groups", []):
            keys.add(("Group", None, str(g)))
    return keys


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
) -> tuple[list[tuple[str | None, dict[str, Any]]], set[str], set[tuple[str, str]], bool]:
    """Collect direct (scope_ns_or_None, rule) pairs, bound cluster roles, bound roles, and masters flag."""
    keys = _effective_subject_keys(cluster, subject)
    is_master = ("Group", None, "system:masters") in keys
    scoped_rules: list[tuple[str | None, dict[str, Any]]] = []
    bound_cluster_roles: set[str] = set()
    bound_roles: set[tuple[str, str]] = set()

    if is_master:
        scoped_rules.append(
            (None, {"api_groups": ["*"], "resources": ["*"], "verbs": ["*"], "resource_names": []})
        )

    for crb in cluster.get("cluster_role_bindings", []):
        if _binding_matches_keys(list(crb.get("subjects", [])), keys):
            ref = crb.get("role_ref", {})
            if ref.get("kind") == "ClusterRole":
                cr_name = str(ref.get("name", ""))
                bound_cluster_roles.add(cr_name)
                for r in cluster_roles.get(cr_name, []):
                    scoped_rules.append((None, r))

    for rb in cluster.get("role_bindings", []):
        rb_ns = str(rb["namespace"])
        if _binding_matches_keys(list(rb.get("subjects", [])), keys, default_ns=rb_ns):
            ref = rb.get("role_ref", {})
            ref_kind = str(ref.get("kind", ""))
            ref_name = str(ref.get("name", ""))
            if ref_kind == "Role":
                bound_roles.add((rb_ns, ref_name))
                for r in ns_roles.get((rb_ns, ref_name), []):
                    scoped_rules.append((rb_ns, r))
            elif ref_kind == "ClusterRole":
                # RoleBinding referencing a ClusterRole is strictly scoped to rb_ns!
                for r in cluster_roles.get(ref_name, []):
                    scoped_rules.append((rb_ns, r))

    return scoped_rules, bound_cluster_roles, bound_roles, is_master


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


def _has_cluster_admin(scoped_rules: list[tuple[str | None, dict[str, Any]]]) -> bool:
    return _rules_allow(scoped_rules, "*", "*", "*", namespace=None)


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
    scoped_rules, _, _, is_master = _collect_direct_scoped_rules(
        cluster, subject, cluster_roles, ns_roles
    )
    if is_master:
        return True
    return _rules_allow(
        scoped_rules,
        api_group=api_group,
        resource=resource,
        verb=verb,
        namespace=namespace,
        resource_name=resource_name,
    )


def _all_declared_principals(cluster: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str], set[str]]:
    """Collect all ServiceAccounts and Users (for evaluation) plus known Users and Groups."""
    principals_by_id: dict[str, dict[str, Any]] = {}
    known_users: set[str] = set()
    known_groups: set[str] = {"system:masters", "system:authenticated", "system:serviceaccounts"}

    for ns_obj in cluster.get("namespaces", []):
        known_groups.add(f"system:serviceaccounts:{ns_obj['name']}")

    for sa in cluster.get("service_accounts", []):
        sub = {
            "kind": "ServiceAccount",
            "namespace": str(sa["namespace"]),
            "name": str(sa["name"]),
        }
        principals_by_id[subject_id(sub)] = sub
        known_groups.add(f"system:serviceaccounts:{sa['namespace']}")
        for g in sa.get("groups", []):
            known_groups.add(str(g))

    for binding_key in ("cluster_role_bindings", "role_bindings"):
        for b in cluster.get(binding_key, []):
            b_ns = b.get("namespace")
            for sub in b.get("subjects", []):
                kind = str(sub.get("kind", ""))
                name = str(sub.get("name", ""))
                if kind == "User":
                    known_users.add(name)
                    u_sub = {"kind": "User", "name": name}
                    principals_by_id.setdefault(subject_id(u_sub), u_sub)
                elif kind == "Group":
                    known_groups.add(name)
                elif kind == "ServiceAccount":
                    sa_ns = str(sub.get("namespace") or b_ns or "default")
                    sa_sub = {"kind": "ServiceAccount", "namespace": sa_ns, "name": name}
                    principals_by_id.setdefault(subject_id(sa_sub), sa_sub)

    for pod in cluster.get("pods", []):
        p_ns = str(pod.get("namespace", "default"))
        p_sa = str(pod.get("service_account", "default"))
        sa_sub = {"kind": "ServiceAccount", "namespace": p_ns, "name": p_sa}
        principals_by_id.setdefault(subject_id(sa_sub), sa_sub)
        known_groups.add(f"system:serviceaccounts:{p_ns}")

    principals = [principals_by_id[k] for k in sorted(principals_by_id)]
    return principals, known_users, known_groups


def _rule_sig(scope_ns: str | None, rule: dict[str, Any]) -> tuple[Any, ...]:
    return (
        scope_ns,
        tuple(sorted(str(x) for x in rule.get("api_groups", []))),
        tuple(sorted(str(x) for x in rule.get("resources", []))),
        tuple(sorted(str(x) for x in rule.get("verbs", []))),
        tuple(sorted(str(x) for x in rule.get("resource_names", []))),
    )


def analyze_privilege_escalations(cluster: dict[str, Any]) -> dict[str, Any]:
    """Compute multi-hop RBAC privilege-escalation closure across all cluster principals."""
    cluster_roles = _resolve_cluster_roles(cluster)
    ns_roles = _resolve_namespaced_roles(cluster)
    namespaces = sorted({str(ns["name"]) for ns in cluster.get("namespaces", [])})
    principals, known_users, known_groups = _all_declared_principals(cluster)

    # Pre-index direct scoped rules for every principal, user, and group.
    direct_by_principal: dict[str, tuple[list[tuple[str | None, dict[str, Any]]], set[str], set[tuple[str, str]]]] = {}
    for p in principals:
        sid = subject_id(p)
        srules, bcr, br, _ = _collect_direct_scoped_rules(cluster, p, cluster_roles, ns_roles)
        direct_by_principal[sid] = (srules, bcr, br)

    direct_by_group: dict[str, tuple[list[tuple[str | None, dict[str, Any]]], set[str], set[tuple[str, str]]]] = {}
    for g in sorted(known_groups):
        srules, bcr, br, _ = _collect_direct_scoped_rules(
            cluster, {"kind": "Group", "name": g}, cluster_roles, ns_roles
        )
        direct_by_group[g] = (srules, bcr, br)

    sa_list = [p for p in principals if p["kind"] == "ServiceAccount"]
    all_cr_names = sorted(cluster_roles.keys())
    all_role_keys = sorted(ns_roles.keys())
    wildcard_rule = {"api_groups": ["*"], "resources": ["*"], "verbs": ["*"], "resource_names": []}

    direct_cluster_admins: list[str] = []
    escalated_cluster_admins: list[str] = []
    escalation_paths: dict[str, list[str]] = {}
    secret_readers_by_ns: dict[str, set[str]] = {ns: set() for ns in namespaces}
    ephemeral_injectors: set[str] = set()

    for p in principals:
        sid = subject_id(p)
        init_rules, init_bcr, init_br = direct_by_principal[sid]

        if _has_cluster_admin(init_rules):
            direct_cluster_admins.append(sid)

        # Iterative capability expansion with provenance tracking for shortest escalation chain.
        cur_rules: list[tuple[str | None, dict[str, Any]]] = list(init_rules)
        seen_sigs: set[tuple[Any, ...]] = {_rule_sig(sc, r) for sc, r in cur_rules}
        bound_cr: set[str] = set(init_bcr)
        bound_r: set[tuple[str, str]] = set(init_br)

        # Provenance: map each rule_sig -> shortest step list that introduced it (empty list = direct).
        rule_provenance: dict[tuple[Any, ...], list[str]] = {sig: [] for sig in seen_sigs}
        cr_provenance: dict[str, list[str]] = {cr: [] for cr in bound_cr}
        r_provenance: dict[tuple[str, str], list[str]] = {rk: [] for rk in bound_r}

        def _min_provenance_for_perm(
            api_group: str,
            resource: str,
            verb: str,
            namespace: str | None = None,
            resource_name: str | None = None,
        ) -> list[str] | None:
            best: list[str] | None = None
            for sc, r in cur_rules:
                if sc is not None and sc != namespace:
                    continue
                if _rule_allows(r, api_group, resource, verb, resource_name=resource_name):
                    prov = rule_provenance[_rule_sig(sc, r)]
                    if best is None or (len(prov), prov) < (len(best), best):
                        best = prov
            return best

        def _merge_steps(a: list[str], b: list[str], new_step: str) -> list[str]:
            merged: list[str] = []
            for st in a + b + [new_step]:
                if st not in merged:
                    merged.append(st)
            return merged

        def _add_rules(
            new_rules: list[tuple[str | None, dict[str, Any]]],
            step_chain: list[str],
            new_bcr: set[str] | None = None,
            new_br: set[tuple[str, str]] | None = None,
        ) -> bool:
            progressed = False
            for sc, r in new_rules:
                sig = _rule_sig(sc, r)
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    cur_rules.append((sc, r))
                    rule_provenance[sig] = list(step_chain)
                    progressed = True
                elif (len(step_chain), step_chain) < (len(rule_provenance[sig]), rule_provenance[sig]):
                    rule_provenance[sig] = list(step_chain)
                    progressed = True
            if new_bcr:
                for crn in new_bcr:
                    if crn not in bound_cr:
                        bound_cr.add(crn)
                        cr_provenance[crn] = list(step_chain)
                        progressed = True
                    elif (len(step_chain), step_chain) < (len(cr_provenance[crn]), cr_provenance[crn]):
                        cr_provenance[crn] = list(step_chain)
                        progressed = True
            if new_br:
                for rkey in new_br:
                    if rkey not in bound_r:
                        bound_r.add(rkey)
                        r_provenance[rkey] = list(step_chain)
                        progressed = True
                    elif (len(step_chain), step_chain) < (len(r_provenance[rkey]), r_provenance[rkey]):
                        r_provenance[rkey] = list(step_chain)
                        progressed = True
            return progressed

        def _any_write_prov(
            resource: str,
            namespace: str | None = None,
            resource_name: str | None = None,
            verbs: tuple[str, ...] = ("create", "update", "patch"),
        ) -> list[str] | None:
            best: list[str] | None = None
            for v in verbs:
                prov = _min_provenance_for_perm(
                    RBAC_API_GROUP, resource, v, namespace=namespace, resource_name=resource_name
                )
                if prov is not None and (best is None or (len(prov), prov) < (len(best), best)):
                    best = prov
            return best

        # Fixed-point expansion over all 6 escalation mechanisms
        changed = True
        while changed:
            changed = False

            # 1. bind_clusterrole: bind on clusterroles + write on clusterrolebindings
            crb_write = _any_write_prov("clusterrolebindings", namespace=None)
            if crb_write is not None:
                for cr_name in all_cr_names:
                    bind_prov = _min_provenance_for_perm(
                        RBAC_API_GROUP, "clusterroles", "bind", namespace=None, resource_name=cr_name
                    )
                    if bind_prov is not None:
                        chain = _merge_steps(bind_prov, crb_write, f"bind_clusterrole:{cr_name}")
                        if _add_rules(
                            [(None, r) for r in cluster_roles[cr_name]],
                            chain,
                            new_bcr={cr_name},
                        ):
                            changed = True

            # 2. bind_role: bind on roles/clusterroles + write on rolebindings in ns
            for ns in namespaces:
                rb_write = _any_write_prov("rolebindings", namespace=ns)
                if rb_write is None:
                    continue
                for r_ns, r_name in all_role_keys:
                    if r_ns != ns:
                        continue
                    bind_prov = _min_provenance_for_perm(
                        RBAC_API_GROUP, "roles", "bind", namespace=ns, resource_name=r_name
                    )
                    if bind_prov is not None:
                        chain = _merge_steps(bind_prov, rb_write, f"bind_role:{ns}/{r_name}")
                        if _add_rules(
                            [(ns, r) for r in ns_roles[(ns, r_name)]],
                            chain,
                            new_br={(ns, r_name)},
                        ):
                            changed = True
                for cr_name in all_cr_names:
                    bind_prov = _min_provenance_for_perm(
                        RBAC_API_GROUP, "clusterroles", "bind", namespace=None, resource_name=cr_name
                    )
                    if bind_prov is not None:
                        chain = _merge_steps(bind_prov, rb_write, f"bind_clusterrole_in_ns:{ns}:{cr_name}")
                        if _add_rules([(ns, r) for r in cluster_roles[cr_name]], chain):
                            changed = True

            # 3. escalate_clusterrole:
            #    (a) escalate + update/patch on a bound ClusterRole -> cluster-admin
            #    (b) escalate + create on clusterroles + write on clusterrolebindings -> cluster-admin
            for cr_name in sorted(bound_cr):
                esc_prov = _min_provenance_for_perm(
                    RBAC_API_GROUP, "clusterroles", "escalate", namespace=None, resource_name=cr_name
                )
                upd_prov = _any_write_prov(
                    "clusterroles", namespace=None, resource_name=cr_name, verbs=("update", "patch")
                )
                if esc_prov is not None and upd_prov is not None:
                    base_chain = _merge_steps(cr_provenance[cr_name], esc_prov, f"escalate_clusterrole:{cr_name}")
                    chain = _merge_steps(base_chain, upd_prov, f"escalate_clusterrole:{cr_name}")
                    if _add_rules([(None, wildcard_rule)], chain):
                        changed = True

            esc_any_cr = _min_provenance_for_perm(RBAC_API_GROUP, "clusterroles", "escalate", namespace=None)
            cr_create = _min_provenance_for_perm(RBAC_API_GROUP, "clusterroles", "create", namespace=None)
            if esc_any_cr is not None and cr_create is not None and crb_write is not None:
                c1 = _merge_steps(esc_any_cr, cr_create, "escalate_clusterrole:create_and_bind")
                chain = _merge_steps(c1, crb_write, "escalate_clusterrole:create_and_bind")
                if _add_rules([(None, wildcard_rule)], chain):
                    changed = True

            # 4. escalate_role (namespace-scoped)
            for ns, r_name in sorted(bound_r):
                esc_prov = _min_provenance_for_perm(
                    RBAC_API_GROUP, "roles", "escalate", namespace=ns, resource_name=r_name
                )
                upd_prov = _any_write_prov(
                    "roles", namespace=ns, resource_name=r_name, verbs=("update", "patch")
                )
                if esc_prov is not None and upd_prov is not None:
                    base_chain = _merge_steps(r_provenance[(ns, r_name)], esc_prov, f"escalate_role:{ns}/{r_name}")
                    chain = _merge_steps(base_chain, upd_prov, f"escalate_role:{ns}/{r_name}")
                    if _add_rules([(ns, wildcard_rule)], chain):
                        changed = True

            for ns in namespaces:
                esc_ns_r = _min_provenance_for_perm(RBAC_API_GROUP, "roles", "escalate", namespace=ns)
                r_create = _min_provenance_for_perm(RBAC_API_GROUP, "roles", "create", namespace=ns)
                rb_write = _any_write_prov("rolebindings", namespace=ns)
                if esc_ns_r is not None and r_create is not None and rb_write is not None:
                    c1 = _merge_steps(esc_ns_r, r_create, f"escalate_role:{ns}/create_and_bind")
                    chain = _merge_steps(c1, rb_write, f"escalate_role:{ns}/create_and_bind")
                    if _add_rules([(ns, wildcard_rule)], chain):
                        changed = True

            # 5. impersonate (groups, users, serviceaccounts)
            for grp in sorted(known_groups):
                imp_prov = _min_provenance_for_perm("", "groups", "impersonate", namespace=None, resource_name=grp)
                if imp_prov is not None:
                    g_rules, g_bcr, g_br = direct_by_group[grp]
                    chain = _merge_steps(imp_prov, [], f"impersonate:group:{grp}")
                    if _add_rules(g_rules, chain, new_bcr=g_bcr, new_br=g_br):
                        changed = True

            for uname in sorted(known_users):
                imp_prov = _min_provenance_for_perm("", "users", "impersonate", namespace=None, resource_name=uname)
                if imp_prov is not None:
                    u_sid = f"user:{uname}"
                    if u_sid in direct_by_principal:
                        u_rules, u_bcr, u_br = direct_by_principal[u_sid]
                        chain = _merge_steps(imp_prov, [], f"impersonate:{u_sid}")
                        if _add_rules(u_rules, chain, new_bcr=u_bcr, new_br=u_br):
                            changed = True

            for sa in sa_list:
                sa_ns = str(sa["namespace"])
                sa_name = str(sa["name"])
                sa_sid = subject_id(sa)
                if sa_sid == sid:
                    continue
                imp_prov = _min_provenance_for_perm(
                    "", "serviceaccounts", "impersonate", namespace=sa_ns, resource_name=sa_name
                )
                if imp_prov is not None:
                    sa_rules, sa_bcr, sa_br = direct_by_principal[sa_sid]
                    chain = _merge_steps(imp_prov, [], f"impersonate:{sa_sid}")
                    if _add_rules(sa_rules, chain, new_bcr=sa_bcr, new_br=sa_br):
                        changed = True

                # 6. mint_sa_token (create on serviceaccounts/token)
                tok_prov = _min_provenance_for_perm(
                    "", "serviceaccounts/token", "create", namespace=sa_ns, resource_name=sa_name
                )
                if tok_prov is not None:
                    sa_rules, sa_bcr, sa_br = direct_by_principal[sa_sid]
                    chain = _merge_steps(tok_prov, [], f"mint_sa_token:{sa_sid}")
                    if _add_rules(sa_rules, chain, new_bcr=sa_bcr, new_br=sa_br):
                        changed = True

        # Check final escalated capabilities for `sid`
        ca_prov = _min_provenance_for_perm("*", "*", "*", namespace=None)
        if ca_prov is not None and sid not in direct_cluster_admins:
            escalated_cluster_admins.append(sid)
            escalation_paths[sid] = ca_prov

        for ns in namespaces:
            if _rules_allow(cur_rules, "", "secrets", "get", namespace=ns) or _rules_allow(
                cur_rules, "", "secrets", "list", namespace=ns
            ):
                secret_readers_by_ns[ns].add(sid)

        for ns in namespaces:
            if _rules_allow(cur_rules, "", "pods/ephemeralcontainers", "update", namespace=ns) or _rules_allow(
                cur_rules, "", "pods/ephemeralcontainers", "patch", namespace=ns
            ):
                ephemeral_injectors.add(sid)
                break

    all_admins = sorted(set(direct_cluster_admins) | set(escalated_cluster_admins))
    return {
        "cluster_admins": all_admins,
        "direct_cluster_admins": sorted(set(direct_cluster_admins)),
        "escalated_cluster_admins": sorted(set(escalated_cluster_admins)),
        "escalation_paths": {k: escalation_paths[k] for k in sorted(escalation_paths)},
        "secret_readers_by_namespace": {
            ns: sorted(secret_readers_by_ns[ns]) for ns in sorted(secret_readers_by_ns)
        },
        "ephemeral_container_injectors": sorted(ephemeral_injectors),
    }
