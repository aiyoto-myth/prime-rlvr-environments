# Task: `k8s-rbac-policy-audit` — Kubernetes RBAC, NetworkPolicy & Admission Security Evaluator Repair

## Background

`k8s_guard` is a deterministic offline Kubernetes cluster security evaluator that analyzes RBAC authorization, multi-hop privilege escalation chains, NetworkPolicy lateral-movement paths, and Pod Security Admission compliance across a cluster snapshot.

Public smoke tests pass, but security red-team exercises surfaced four subtle interacting defects across `k8s_guard/rbac.py`, `k8s_guard/netpol.py`, and `k8s_guard/admission.py` that cause false negatives on privilege escalation, lateral movement, and container admission bypasses.

## Requirements

Fix all bugs inside `k8s_guard/` (`__init__.py`, `models.py`, `rbac.py`, `netpol.py`, `admission.py`, `auditor.py`) so that:

### 1. RBAC Wildcard, Subresource, Aggregated ClusterRole & Implicit Group Inheritance (`k8s_guard/rbac.py`)
- `can_perform(cluster, subject, api_group, resource, verb, namespace=None, resource_name=None)` must accurately evaluate direct (0-hop) Kubernetes RBAC rules:
  - **Wildcards**:
    - `"*"` in `api_groups` matches any API group (including `""`).
    - `"*"` in `verbs` matches any verb.
    - `"*"` in `resources` matches any resource and subresource.
    - Subresource wildcard `"<base>/*"` (e.g. `"pods/*"`) matches any subresource `"<base>/<sub...>"` (e.g. `"pods/exec"`, `"pods/ephemeralcontainers"`), whereas `"pods"` alone does **not** match `"pods/exec"`.
  - **`resource_names` scoping**: If a rule defines a non-empty `resource_names` list, it matches **only** when `resource_name is not None` and `resource_name in rule["resource_names"]`. A `resource_names`-scoped rule must never satisfy an unrestricted (`resource_name=None`) check.
  - **Aggregated `ClusterRole`s**: If a `ClusterRole` defines a non-empty `aggregation_selector`, it inherits all rules from every other `ClusterRole` whose `labels` match `aggregation_selector` (resolved to fixed point for multi-level aggregation).
  - **Implicit & explicit groups**:
    - Every `ServiceAccount(namespace=ns, name=name)` automatically belongs to groups `"system:authenticated"`, `"system:serviceaccounts"`, and `f"system:serviceaccounts:{ns}"`, plus any explicit `groups` declared on its `service_accounts` entry.
    - Every `User` belongs to `"system:authenticated"` plus any explicit `groups`.
    - Membership in `"system:masters"` grants full cluster-admin (`*/*/*` cluster-wide).
  - **Binding scope**: `ClusterRoleBinding` grants rules cluster-wide (`namespace=None` and all namespaces). `RoleBinding` in namespace `rb_ns` (whether referencing a `Role` or `ClusterRole`) grants rules **only** within `rb_ns`.

### 2. Multi-Hop RBAC Privilege-Escalation Chains (`k8s_guard/rbac.py`)
- `analyze_privilege_escalations(cluster)` must compute the transitive fixed-point closure of permissions for all declared principals (`ServiceAccount`s in `service_accounts`/`pods`/bindings and `User`s in bindings) across six Kubernetes escalation mechanisms:
  1. **`bind_clusterrole`**: `bind` on `("rbac.authorization.k8s.io", "clusterroles")` (matching `cr_name`) at cluster scope AND (`create` | `update` | `patch`) on `("rbac.authorization.k8s.io", "clusterrolebindings")` at cluster scope -> acquires all rules of `ClusterRole` `cr_name` at cluster scope (and marks `cr_name` as bound).
  2. **`bind_role`**: `bind` on `("rbac.authorization.k8s.io", "roles")` in namespace `ns` (for `r_name`) or `("rbac.authorization.k8s.io", "clusterroles")` (for `cr_name`) AND (`create` | `update` | `patch`) on `("rbac.authorization.k8s.io", "rolebindings")` in `ns` -> acquires all rules of that Role/ClusterRole within `ns`.
  3. **`escalate_clusterrole`**: `escalate` on `("rbac.authorization.k8s.io", "clusterroles")` at cluster scope AND either (`update` | `patch` on a `ClusterRole` bound to the subject at cluster scope) OR (`create` on `clusterroles` + write on `clusterrolebindings`) -> escalates to full `cluster-admin` (`*/*/*` cluster-wide).
  4. **`escalate_role`**: Namespace-scoped equivalent on `("rbac.authorization.k8s.io", "roles")` in `ns` -> acquires `*/*/*` within `ns`.
  5. **`impersonate`**: `impersonate` on `("", "groups")` (at cluster scope; impersonating `"system:masters"` or unrestricted `resource_names=[]` grants `cluster-admin`), `("", "users")` (at cluster scope), or `("", "serviceaccounts")` (in `sa_ns` or cluster-wide) -> inherits all direct permissions and bindings of the impersonated principal.
  6. **`mint_sa_token`**: `create` on `("", "serviceaccounts/token")` (in `sa_ns` or cluster-wide, respecting `resource_names`) -> inherits all direct permissions and bindings of the target `ServiceAccount`.
- Return schema:
  - `cluster_admins`: sorted list of canonical subject IDs (`"sa:<ns>:<name>"`, `"user:<name>"`) with direct OR escalated `cluster-admin`.
  - `direct_cluster_admins`: sorted list of subjects with direct (0-hop) `cluster-admin`.
  - `escalated_cluster_admins`: sorted list of subjects without direct `cluster-admin` that reach it via >=1 escalation hop.
  - `escalation_paths`: dict mapping each subject in `escalated_cluster_admins` to a non-empty list of escalation step strings (e.g. `["mint_sa_token:sa:dev:helper", "impersonate:user:ops", "bind_clusterrole:cluster-admin"]`).
  - `secret_readers_by_namespace`: dict mapping each namespace name to sorted list of subjects able to `get` or `list` `secrets` in that namespace after escalation closure.
  - `ephemeral_container_injectors`: sorted list of subjects able to `update` or `patch` `pods/ephemeralcontainers` in any namespace after escalation closure.

### 3. NetworkPolicy Default-Allow Egress & Namespace/Pod Selector Semantics (`k8s_guard/netpol.py`)
- `is_flow_allowed(cluster, src_pod, dst_pod, port)` must enforce exact Kubernetes NetworkPolicy semantics:
  - **`policy_types` inference**: If `policy_types` is omitted/empty, `"Ingress"` is always inferred, and `"Egress"` is inferred if `"egress"` is present (not `None`).
  - **Default-ALLOW**: If **no** NetworkPolicy in `src_pod`'s namespace selects `src_pod` with `"Egress"` in `policy_types`, egress is **ALLOWED**. Same for `"Ingress"` on `dst_pod`. If one or more policies select the pod for that direction, policies are additive (**UNION / OR**), and an empty rules list (`egress: []` or `ingress: []`) with no other allowing policy results in **DENY**.
  - **Peer selector semantics**:
    - Both `namespace_selector` (not `None`) AND `pod_selector` (not `None`) in the same peer require **logical AND** (`ns_match and pod_match`).
    - Only `namespace_selector` (not `None`) matches all pods in namespaces matching `namespace_selector`.
    - Only `pod_selector` (not `None`) matches pods **strictly inside the NetworkPolicy's own namespace** whose labels match `pod_selector`.
    - Empty selector `{}` matches **all** namespaces/pods (do NOT treat `{}` as falsy!). Empty peer `{}` matches all pods in all namespaces.
  - **Ports**: If `ports` is empty/omitted on a rule, all ports are allowed; if non-empty, `port` must be listed.

### 4. Pod Security Admission across `containers`, `init_containers` & `ephemeral_containers` (`k8s_guard/admission.py`)
- `evaluate_pod_security(pod, profile)` must enforce Kubernetes Pod Security Standards (`privileged`, `baseline`, `restricted`) across **all three** container lists:
  - `containers` -> violation prefix `container:<name>:...`
  - `init_containers` -> violation prefix `init_container:<name>:...`
  - `ephemeral_containers` -> violation prefix `ephemeral_container:<name>:...`
- Violation codes (sorted, deduplicated):
  - **`privileged`**: always admitted (`violations: []`).
  - **`baseline`** (and inherited by `restricted`):
    - Pod-level: `pod:host_network`, `pod:host_pid`, `pod:host_ipc`, `pod:host_path_volume:<vol_name>`.
    - Container-level: `<kind>:<name>:privileged`, `<kind>:<name>:seccomp_unconfined`, `<kind>:<name>:forbidden_capability:<CAP>` (for caps not in `BASELINE_ALLOWED_CAPS`, or not in `RESTRICTED_ALLOWED_CAPS` when `restricted`).
  - **`restricted`** additions:
    - Pod-level: `pod:forbidden_volume_type:<vol_name>:<vtype>` for volume types not in `RESTRICTED_VOLUME_TYPES` (excluding `hostPath`, which emits `pod:host_path_volume:<vol_name>`).
    - Container-level:
      - `<kind>:<name>:allow_privilege_escalation` if `allow_privilege_escalation is not False` (both `True` AND omitted/`None` violate `restricted`!)
      - `<kind>:<name>:run_as_non_root` if `run_as_non_root is not True`
      - `<kind>:<name>:run_as_root_uid` if `run_as_user == 0`
      - `<kind>:<name>:capabilities_drop_all_missing` if `"ALL"` not in uppercase `capabilities_drop`
      - `<kind>:<name>:seccomp_profile_missing` if `seccomp_profile not in {"RuntimeDefault", "Localhost"}` and `seccomp_profile != "Unconfined"`.

## Constraints

- Only edit files under `k8s_guard/`.
- Use Python standard library only. Do not import `os`, `sys`, `subprocess`, `open`, `pickle`, `inspect`, or monkey-patch stdlib modules.
- Run `python3 -m unittest discover -s public_tests -v` to check the public smoke tests.
