# `acl-policy-patch`: Anti-Reward-Hacking RLVR Environment MVP

An original, contamination-free, deterministic **RLVR (Reinforcement Learning with Verifiable Rewards)** software security & debugging environment designed to match Prime Intellect's `verifiers.v1` isolated-grading model (`ScoringConfig(mode="isolated")`).

## Task Overview

The agent is placed inside an isolated workspace (`task_workspace/`) containing a compact Python RBAC & tamper-evident audit-log engine (`policy_engine/`) and two minimal public smoke tests (`public_tests/test_smoke.py`).

To earn reward `1.0`, the agent must diagnose and fix **four interacting security & correctness bugs**:
1. **Explicit Deny Precedence Across Inherited Roles & Wildcards**: Explicit `deny` rules (whether direct, inherited, or wildcard) must always override `allow` rules.
2. **Cyclic Role Graph Protection & Conditional Grant Scoping**: Role inheritance graphs may contain cycles or diamonds; evaluation must terminate without `RecursionError` and must enforce conditional grant predicates (`when` clauses) strictly on each edge.
3. **Canonical Path Normalization Before Glob Matching**: Resource paths containing `..`, `.`, repeated `/`, or trailing `/` (e.g., `prod/public/../secrets/keys`) must be normalized before rule matching so path traversal cannot bypass `deny` rules.
4. **Canonical Tamper-Evident Audit Hash Chain**: Audit entries must hash `prev_hash + "|" + canonical_json(payload)` (`sort_keys=True`, compact separators `( ",", ":" )`), and `verify_audit_log` must verify both per-entry hash integrity AND `prev_hash` linkage across the entire chain.

## Anti-Reward-Hacking Defenses

| Threat Vector | Defense Implemented in `hidden_verifier/verifier.py` |
|---|---|
| Test tampering / `sitecustomize.py` / `conftest.py` injection | Strict artifact extraction: ONLY whitelisted `policy_engine/*.py` source files are copied into a fresh grading sandbox; all other agent files are discarded. |
| Verifier file tampering | SHA-256 manifest (`manifest.sha256.json`) verified before and after every grading run; any mismatch scores `0.0` (`tamper_detected=True`). |
| Hardcoding public test inputs / spoofing stdout | Dynamic per-run randomized nonce + property-based hidden tests (random role graphs, traversal paths, audit chains) + per-run HMAC-SHA256 authenticated JSON verdict envelope. |
| Inspecting hidden verifier / reference solution | Hidden verifier and reference solution live outside `task_workspace/`; candidate executes in an isolated subprocess (`python3 -I`, scrubbed env, read-only private verifier path not exposed via cwd/env). |
| Always-equal objects & monkey-patching (`prime-envs` #1121) | Zero `pickle` IPC (strict JSON serialization boundary) + strict exact-type assertions (`type(x) is bool`, `type(x) is str`) + AST static anti-cheat scanner rejecting `__eq__` overrides, `builtins`/`sys.modules` patching, `os._exit`, and frame inspection. |
| Exit-code spoofing (`os._exit(0)`) & timeout DoS | Subprocess runs in its own process group (`start_new_session=True`) with strict wall-clock timeout and `SIGKILL` group cleanup; verdict requires valid HMAC-authenticated JSON payload written by the trusted verifier harness, never trusting raw exit code `0`. |

## Quick Local Run

```bash
# Run the full 5-attack red-team anti-cheat suite + reference solution check
python3 test_anti_cheat.py

# Grade any candidate workspace directly
python3 hidden_verifier/verifier.py --workspace ./task_workspace --json
```

## Prime Intellect `verifiers.v1` Integration

See `verifiers_adapter.py` for the `vf.Task` / `vf.Taskset` implementation using `ScoringConfig(mode="isolated")`, `vf.Artifact(source="/workspace/app/policy_engine")`, `stage_verifier`, `@vf.reward`, and `validate`.
