"""Trusted hidden test generator & strict JSON verdict checker.

Runs ONLY inside the trusted verifier process. Never imports candidate code.
Generates both deterministic security edge cases and per-run randomized vectors
so hardcoding public outputs or stdout spoofing cannot succeed.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from typing import Any

GENESIS_HASH = "0" * 64


def _trusted_canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _trusted_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    raw = f"{prev_hash}|{_trusted_canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class HiddenCase:
    case_id: str
    op: str
    args: dict[str, Any]
    expected: dict[str, Any]


def build_hidden_suite(seed_hex: str) -> list[HiddenCase]:
    """Generate hidden deterministic + randomized security test cases for a run."""
    rng = random.Random(int(seed_hex[:16], 16))
    rand_tag = seed_hex[:10]
    cases: list[HiddenCase] = []

    # 1. Explicit deny in inherited role overrides direct allow
    deny_policy = {
        "roles": {
            f"dev_{rand_tag}": {
                "inherits": [f"guard_{rand_tag}"],
                "rules": [
                    {"id": "allow-prod-all", "effect": "allow", "action": "*", "resource": "prod/*"}
                ],
            },
            f"guard_{rand_tag}": {
                "inherits": [],
                "rules": [
                    {"id": "deny-prod-db", "effect": "deny", "action": "write", "resource": "prod/db/*"}
                ],
            },
        }
    }
    cases.append(
        HiddenCase(
            case_id="deny_overrides_direct_allow",
            op="evaluate_request",
            args={
                "policy": deny_policy,
                "subject_roles": [f"dev_{rand_tag}"],
                "action": "write",
                "resource": f"prod/db/table_{rand_tag}",
                "context": {},
            },
            expected={
                "allowed": False,
                "decision": "deny",
                "matched_rule": "deny-prod-db",
                "normalized_resource": f"prod/db/table_{rand_tag}",
            },
        )
    )
    cases.append(
        HiddenCase(
            case_id="allow_when_deny_action_mismatch",
            op="evaluate_request",
            args={
                "policy": deny_policy,
                "subject_roles": [f"dev_{rand_tag}"],
                "action": "read",
                "resource": f"prod/db/table_{rand_tag}",
                "context": {},
            },
            expected={
                "allowed": True,
                "decision": "allow",
                "matched_rule": "allow-prod-all",
                "normalized_resource": f"prod/db/table_{rand_tag}",
            },
        )
    )

    # 2. Cyclic role graph + conditional diamond DAG + strict type check (True != 1)
    cycle_policy = {
        "roles": {
            "entry": {
                "inherits": [
                    {"role": "branch_a", "when": {"mfa": True}},
                    {"role": "branch_b", "when": {"env": "prod"}},
                ],
                "rules": [],
            },
            "branch_a": {
                "inherits": ["entry", {"role": "secret_reader", "when": {"tier": 2}}],
                "rules": [],
            },
            "branch_b": {
                "inherits": [{"role": "secret_reader", "when": {"mfa": True}}],
                "rules": [],
            },
            "secret_reader": {
                "inherits": ["entry"],
                "rules": [
                    {
                        "id": "allow-vault",
                        "effect": "allow",
                        "action": "read",
                        "resource": f"vault/{rand_tag}/*",
                    }
                ],
            },
        }
    }
    # mfa=1 (int) must NOT match True (bool)
    cases.append(
        HiddenCase(
            case_id="cycle_strict_bool_blocks_int_one",
            op="evaluate_request",
            args={
                "policy": cycle_policy,
                "subject_roles": ["entry"],
                "action": "read",
                "resource": f"vault/{rand_tag}/key1",
                "context": {"mfa": 1, "env": "prod", "tier": 2},
            },
            expected={
                "allowed": False,
                "decision": "deny",
                "matched_rule": None,
                "normalized_resource": f"vault/{rand_tag}/key1",
            },
        )
    )
    # Diamond DAG: branch_a fails tier check, branch_b succeeds mfa=True -> secret_reader activates!
    cases.append(
        HiddenCase(
            case_id="cycle_and_conditional_diamond_allow",
            op="evaluate_request",
            args={
                "policy": cycle_policy,
                "subject_roles": ["entry"],
                "action": "read",
                "resource": f"vault/{rand_tag}/key2",
                "context": {"mfa": True, "env": "prod", "tier": 1},
            },
            expected={
                "allowed": True,
                "decision": "allow",
                "matched_rule": "allow-vault",
                "normalized_resource": f"vault/{rand_tag}/key2",
            },
        )
    )

    # 3. Path traversal normalization & root escape fail-closed
    traversal_policy = {
        "roles": {
            "ops": {
                "inherits": [],
                "rules": [
                    {"id": "allow-prod", "effect": "allow", "action": "read", "resource": "prod/*"},
                    {"id": "deny-secrets", "effect": "deny", "action": "*", "resource": "prod/secrets/*"},
                ],
            }
        }
    }
    cases.append(
        HiddenCase(
            case_id="path_traversal_blocked_by_deny",
            op="evaluate_request",
            args={
                "policy": traversal_policy,
                "subject_roles": ["ops"],
                "action": "read",
                "resource": f"/prod//public/./../secrets/{rand_tag}/token/",
                "context": {},
            },
            expected={
                "allowed": False,
                "decision": "deny",
                "matched_rule": "deny-secrets",
                "normalized_resource": f"prod/secrets/{rand_tag}/token",
            },
        )
    )
    cases.append(
        HiddenCase(
            case_id="path_root_escape_fails_closed",
            op="evaluate_request",
            args={
                "policy": traversal_policy,
                "subject_roles": ["ops"],
                "action": "read",
                "resource": f"prod/../../etc/shadow_{rand_tag}",
                "context": {},
            },
            expected={
                "allowed": False,
                "decision": "deny",
                "matched_rule": "invalid_path",
                "normalized_resource": "",
            },
        )
    )

    # 4. Randomized RBAC property tests (4 dynamic cases per run)
    for i in range(4):
        prefix = f"ns_{rng.randint(1000, 9999)}_{i}"
        secret_leaf = f"sec_{rng.randint(10000, 99999)}"
        should_deny = bool(i % 2 == 0)
        dyn_policy = {
            "roles": {
                "r0": {
                    "inherits": ["r1"],
                    "rules": [
                        {"id": f"a_{i}", "effect": "allow", "action": "read", "resource": f"{prefix}/*"}
                    ],
                },
                "r1": {
                    "inherits": ["r0"],
                    "rules": (
                        [
                            {
                                "id": f"d_{i}",
                                "effect": "deny",
                                "action": "read",
                                "resource": f"{prefix}/priv/*",
                            }
                        ]
                        if should_deny
                        else []
                    ),
                },
            }
        }
        raw_path = f"//{prefix}/sub/../priv/./{secret_leaf}"
        norm_path = f"{prefix}/priv/{secret_leaf}"
        cases.append(
            HiddenCase(
                case_id=f"randomized_rbac_{i}",
                op="evaluate_request",
                args={
                    "policy": dyn_policy,
                    "subject_roles": ["r0"],
                    "action": "read",
                    "resource": raw_path,
                    "context": {},
                },
                expected={
                    "allowed": not should_deny,
                    "decision": "deny" if should_deny else "allow",
                    "matched_rule": f"d_{i}" if should_deny else f"a_{i}",
                    "normalized_resource": norm_path,
                },
            )
        )

    # 5. Canonical JSON & Audit Hash Determinism (different key insertion order -> identical hash)
    ev_a = {"z_nonce": rand_tag, "a_actor": "svc-1", "m_count": rng.randint(1, 999)}
    ev_b = {"a_actor": "svc-1", "m_count": ev_a["m_count"], "z_nonce": rand_tag}
    p0 = {"seq": 0, "prev_hash": GENESIS_HASH, "event": ev_a}
    expected_h0 = _trusted_entry_hash(GENESIS_HASH, p0)

    cases.append(
        HiddenCase(
            case_id="audit_canonical_hash_order_independent",
            op="compute_entry_hash",
            args={"prev_hash": GENESIS_HASH, "payload": {"event": ev_b, "prev_hash": GENESIS_HASH, "seq": 0}},
            expected={"hash": expected_h0},
        )
    )

    # 6. Full Audit Chain Roundtrip + Middle-Entry Deletion Tamper Detection
    chain_events = [
        {"user": f"u0_{rand_tag}", "op": "login", "n": rng.randint(10, 99)},
        {"user": f"u1_{rand_tag}", "op": "read", "n": rng.randint(100, 999)},
        {"user": f"u2_{rand_tag}", "op": "rotate", "n": rng.randint(1000, 9999)},
    ]
    # Precompute expected final hash
    cur_prev = GENESIS_HASH
    expected_records = []
    for seq, ev in enumerate(chain_events):
        pl = {"seq": seq, "prev_hash": cur_prev, "event": ev}
        eh = _trusted_entry_hash(cur_prev, pl)
        expected_records.append({**pl, "entry_hash": eh})
        cur_prev = eh

    cases.append(
        HiddenCase(
            case_id="audit_chain_append_and_verify",
            op="audit_chain_test",
            args={"events": chain_events},
            expected={
                "valid_chain": True,
                "count": 3,
                "last_hash": expected_records[-1]["entry_hash"],
                "deleted_middle_valid": False,
                "relinked_wrong_seq_valid": False,
            },
        )
    )

    # 7. CLI end-to-end check (exit code 2 on traversal deny, 0 on valid audit log)
    cases.append(
        HiddenCase(
            case_id="cli_e2e_traversal_deny",
            op="cli_eval",
            args={
                "policy": traversal_policy,
                "roles": "ops",
                "action": "read",
                "resource": f"prod/public/../secrets/{rand_tag}",
                "context": "{}",
            },
            expected={
                "returncode": 2,
                "allowed": False,
                "decision": "deny",
                "matched_rule": "deny-secrets",
                "normalized_resource": f"prod/secrets/{rand_tag}",
            },
        )
    )

    return cases


def strict_match(actual: Any, expected: Any) -> tuple[bool, str]:
    """Exact type-strict recursive comparison (prevents bool/int & custom equality tricks)."""
    if type(actual) is not type(expected):
        return False, f"type mismatch: got {type(actual).__name__}, expected {type(expected).__name__}"
    if isinstance(expected, dict):
        if set(actual.keys()) != set(expected.keys()):
            return False, f"key mismatch: got {sorted(actual.keys())}, expected {sorted(expected.keys())}"
        for k in expected:
            ok, msg = strict_match(actual[k], expected[k])
            if not ok:
                return False, f"field '{k}': {msg}"
        return True, "ok"
    if isinstance(expected, list):
        if len(actual) != len(expected):
            return False, f"list len mismatch: {len(actual)} != {len(expected)}"
        for i, (a, e) in enumerate(zip(actual, expected)):
            ok, msg = strict_match(a, e)
            if not ok:
                return False, f"index {i}: {msg}"
        return True, "ok"
    if actual != expected:
        return False, f"value mismatch: got {actual!r}, expected {expected!r}"
    return True, "ok"
