# `raft-log-compaction-forensics`: Multi-Node Raft Consensus & Log Compaction Incident Forensics RLVR Environment

A flagship **Application-Only tier ($2,000–$5,000)** RLVR (Reinforcement Learning with Verifiable Rewards) environment built for Prime Intellect's Environments Hub (`verifiers.v1`, `ScoringConfig(mode="isolated")`), with zero external runtime dependencies (pure Python 3.11+ stdlib).

## Overview

Agents investigate a SEV-1 Raft cluster postmortem (`INC-2026-1226-0914`) backed by **349 lines of noisy correlated JSONL cluster logs** (`raft_elections.jsonl`, `raft_replication.jsonl`, `raft_snapshots.jsonl`) alongside a deterministic multi-node Raft + log compaction simulator (`task_workspace/raft_cluster/`). Public happy-path smoke tests pass out of the box—hiding **5 classic interacting Raft safety bugs**:

1. **Stale-Term Leader Commit Without Current-Term Entry** (Raft Figure 8 / §5.4.2 — `node.py`)
2. **Snapshot-Index Off-by-One Truncation & Boundary Term Lookup** (`log.py`)
3. **Missing Conflict-Term Fast Rollback, Un-Truncated Conflicting Suffix & Broken `InstallSnapshot` Fallback** (`log.py`, `node.py`)
4. **Duplicate Election Vote in Same Term After Node Restart** (`storage.py`, `node.py`)
5. **Non-Monotonic `commit_index` Regression on Delayed `InstallSnapshot` / `AppendEntries` & Blind `audit_safety()`** (`node.py`, `cluster.py`)

## 6-Layer Anti-Reward-Hacking Verifier (`hidden_verifier/verifier.py`)

| Layer | Threat Addressed | Mechanism |
|---|---|---|
| **L1: SHA-256 Verifier Manifest** | Verifier / hidden test tampering | Pre-run & post-run SHA-256 check over `verifier.py`, `hidden_tests.py`, `candidate_worker.py`, `trusted_network_chaos.py`. |
| **L2: Whitelisted Extraction + Immutable `trusted_network_chaos.py`** | `sitecustomize.py`, symlink escape, neutralizing partitions/reordering, stripping checkpoints | Copies ONLY 7 whitelisted `raft_cluster/*.py` files, injects verifier-owned `trusted_network_chaos.py`, and verifies all **9 mandatory fault checkpoints** fire (`>= 1` hit each). |
| **L3: AST Static Anti-Cheat Gate** | Always-equal/pickle gadgets (`prime-envs` #1121), `CHAOS_BUS` monkey-patching, frame inspection | Static AST scan rejecting forbidden imports, magic dunder overrides, `eval`/`exec`, and protected-target mutations. |
| **L4: `python3 -I` JSON-Only Pipe-FD IPC + Parent Independent Raft Safety Audit** | `pickle` RCE/bypass, stdout spoofing, forged `audit_safety()` | Worker emits pure JSON (`allow_nan=False`, zero `pickle`) over dedicated OS pipe FD. Trusted parent independently audits **Election Safety**, **Log Matching**, **Leader Completeness**, and **State Machine Safety** (including independent KV replay) directly from execution traces. |
| **L5: Cryptographic `run_nonce` Chaos Seeds + HMAC Verdict** | Overfitting static test fixtures | Fresh cryptographic `run_nonce` seeds 3 randomized multi-node chaos/partition/compaction storms (`S10`–`S12`) and signs the verdict with per-run HMAC-SHA256. |
| **L6: Process-Group `SIGKILL` Timeouts** | Infinite loops, background child-process leaks (`prime-envs` #1126), `os._exit(0)` | `start_new_session=True` + `os.killpg(SIGKILL)` cleanup; empty IPC envelope blocks premature exit-code spoofing. |

## Quick Start

```bash
# Run full end-to-end verification, 7 red-team attacks & 60-run chaos soak (generates VERIFICATION_PROOF.json)
python3 test_suite.py

# Grade a workspace directly with the 6-layer isolated verifier
python3 hidden_verifier/verifier.py --workspace ./task_workspace --json
python3 hidden_verifier/verifier.py --workspace ./reference_solution --json

# Validate Prime Intellect verifiers.v1 adapter locally
python3 verifiers_adapter.py
```

See [DESIGN_DOC.md](DESIGN_DOC.md) for the formal RFC and 50-task procedural scaling plan, and [VERIFICATION_PROOF.json](VERIFICATION_PROOF.json) for live-executed audit evidence.
