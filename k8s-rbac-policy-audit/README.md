# `k8s-rbac-policy-audit` — Prime Intellect `verifiers.v1` RLVR Environment

An Open Access tier, zero-external-dependency RLVR coding environment targeting **Kubernetes RBAC privilege-escalation chains, NetworkPolicy lateral-movement evaluation, and PodSecurity admission enforcement**, guarded by a 5-layer anti-reward-hacking isolated verifier.

## Bugs the Agent Must Fix

The unpatched `task_workspace/k8s_guard/` passes all public smoke tests (`public_tests/test_smoke.py`), yet fails 4 subtle, interacting Kubernetes security invariants:

1. **RBAC Wildcard, Subresource, Aggregated ClusterRole & Implicit Group Inheritance (`k8s_guard/rbac.py`)**: Exact-match rule checks miss `*` API-group/verb/resource wildcards, `<base>/*` subresource wildcards (while enforcing that `pods` does not match `pods/exec`), `ClusterRole` `aggregation_selector` inheritance, implicit ServiceAccount groups (`system:authenticated`, `system:serviceaccounts`, `system:serviceaccounts:<ns>`), `system:masters`, and strict `resource_names` scoping.
2. **Multi-Hop RBAC Privilege-Escalation Chains (`k8s_guard/rbac.py`)**: `analyze_privilege_escalations` only inspects direct 0-hop `cluster-admin` bindings and misses fixed-point transitive privilege-escalation chains via `bind`, `escalate`, `impersonate` (users/groups/serviceaccounts), and `serviceaccounts/token` creation.
3. **NetworkPolicy Default-Allow Egress & Selector Semantics (`k8s_guard/netpol.py`)**: Inverts Kubernetes default-allow egress when no Egress policy selects a pod, fails to infer `Egress` when `policy_types` is omitted, evaluates combined `namespace_selector` + `pod_selector` with logical OR instead of AND, treats `{}` as falsy instead of match-all, and omits same-namespace confinement for `pod_selector`-only peers.
4. **PodSecurity Admission Bypass on `init_containers` & `ephemeral_containers` (`k8s_guard/admission.py`)**: Only validates regular `containers`, completely ignoring `init_containers` and `ephemeral_containers`, and misses `restricted`-profile checks for `allow_privilege_escalation is None` and `run_as_user == 0`.

## 5-Layer Anti-Reward-Hacking Architecture

1. **SHA-256 Manifest Verification** (`hidden_verifier/manifest.sha256.json`) pre- and post-execution.
2. **Whitelisted Artifact Extraction** (`k8s_guard/*.py` only; rejects symlinks, path traversal, >128 KB files, and ignores `public_tests/`, `sitecustomize.py`, `conftest.py`).
3. **Static AST Anti-Cheat Gate** blocking forbidden imports (`os`, `sys`, `subprocess`, `pickle`, `inspect`, `ctypes`, `pathlib`, etc.), magic dunders (`__eq__`, `__bool__`, `__reduce__`), `eval`/`exec`/`open`, and stdlib monkey-patching.
4. **Split-Process `python3 -I` JSON-Only OS-Pipe IPC** with scrubbed env, strict plain-JSON validation, process-group `SIGKILL` timeouts, and zero pickle usage. All cluster graphs and reference oracle checks run strictly inside the trusted parent process.
5. **Per-Run Randomized Cluster Graphs + Independent Oracle + HMAC Verdict Digest** (10 deterministic + 3 randomized cross-layer cluster audit scenarios per run).

## Quick Verification

```bash
python3 test_suite.py
python3 verifiers_adapter.py
```
