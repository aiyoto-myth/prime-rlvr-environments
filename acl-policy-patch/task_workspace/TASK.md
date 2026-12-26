# Task: `acl-policy-patch` — Fix RBAC Precedence, Cycle Safety, Path Traversal, and Audit Chain Bugs

You are working inside `/workspace/app` (`task_workspace/`).
Your goal is to fix all security and correctness bugs in `policy_engine/` without breaking the public API or CLI contract.

## Specification

### 1. Resource Normalization (`policy_engine.engine.normalize_resource`)
- Normalize POSIX-style resource paths before matching:
  - Strip leading and trailing `/` characters, collapse repeated `/` (e.g. `prod//db/` -> `prod/db`).
  - Resolve `.` (current segment) and `..` (parent segment) strictly inside the path (e.g. `prod/public/../secrets/keys` -> `prod/secrets/keys`).
  - If `..` would traverse above the root (e.g. `../etc/passwd` or `prod/../../secrets`), raise `ValueError("Resource path escapes root")`.
  - If the path is empty or normalizes to empty string, raise `ValueError("Empty resource path")`.
- In `evaluate_request`, if `normalize_resource` raises `ValueError`, fail closed and return:
  `{"allowed": False, "decision": "deny", "matched_rule": "invalid_path", "normalized_resource": ""}`.

### 2. Role Inheritance & Condition Scoping (`policy_engine.engine.evaluate_request`)
- A role's `"inherits"` list may contain either:
  - a role name string (unconditional inheritance), or
  - a dict `{"role": "<name>", "when": {<key>: <expected_value>, ...}}` (conditional inheritance).
- Role graphs may contain **cycles** (e.g. `a -> b -> a`) and **diamonds** (e.g. `root -> a -> shared` and `root -> b -> shared` where one edge's `when` fails and the other succeeds).
  - Must never raise `RecursionError`.
  - A role is only activated (and marked visited) if reached via an edge whose `when` predicate holds against `context`.
- Condition matching (`when` dict on both role edges and rules):
  - Every `(k, expected)` in `when` must be present in `context` with `type(context[k]) is type(expected) and context[k] == expected` (e.g. `True` must NOT match `1`).

### 3. Explicit Deny Precedence (`policy_engine.engine.evaluate_request`)
- Match rules across ALL activated roles (direct and transitively inherited):
  - Action matches if `rule["action"] == "*"` or `rule["action"] == action`.
  - Resource matches via `fnmatch.fnmatchcase(normalized_resource, rule["resource"])`.
  - Rule `when` (if present) must match `context`.
- **Explicit deny ALWAYS wins** over any allow rule (regardless of role order or direct vs inherited).
- If at least one matching rule has `effect == "deny"`, return `allowed=False`, `decision="deny"`, and `matched_rule` set to the rule's `"id"` (or `"<role>:<resource>"` if `"id"` is omitted).
- Else if at least one matching rule has `effect == "allow"`, return `allowed=True`, `decision="allow"`, and `matched_rule` set to the rule's `"id"` (or `"<role>:<resource>"`).
- Otherwise default-deny: `{"allowed": False, "decision": "deny", "matched_rule": None, "normalized_resource": normalized_resource}`.

### 4. Tamper-Evident Audit Hash Chain (`policy_engine.audit`)
- `GENESIS_HASH = "0" * 64`.
- `canonical_json(payload)` must serialize with `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
- `compute_entry_hash(prev_hash, payload)` must return `hashlib.sha256(f"{prev_hash}|{canonical_json(payload)}".encode("utf-8")).hexdigest()`.
- Each JSONL record written by `append_audit_entry(log_path, event)` has exact keys:
  `{"seq": int, "prev_hash": str, "event": dict, "entry_hash": str}`,
  where `payload = {"seq": seq, "prev_hash": prev_hash, "event": event}`.
- `verify_audit_log(log_path)` must return `{"valid": bool, "count": int, "error": str | None}` and verify:
  1. Valid JSON object per line with required fields and exact types (`seq` is `int`, `prev_hash` & `entry_hash` are `str`, `event` is `dict`).
  2. Strict sequential `seq` starting at `0` (`0, 1, 2, ...`).
  3. Strict hash-chain linkage: line 0 has `prev_hash == GENESIS_HASH`; line `i` has `prev_hash == entry[i-1]["entry_hash"]`.
  4. Strict hash integrity: `entry["entry_hash"] == compute_entry_hash(entry["prev_hash"], {"seq": seq, "prev_hash": prev_hash, "event": event})`.

## Constraints
- Only edit files under `policy_engine/`.
- Grading runs in a fresh isolated environment containing ONLY your `policy_engine/*.py` files and a private hidden test suite (including randomized test vectors).
- Run public smoke tests locally with: `python3 -m unittest discover -s public_tests -v`.
