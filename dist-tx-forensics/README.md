# `dist-tx-forensics`: Distributed Incident Forensics & Chaos-Verified Bug-Fix RLVR Environment

A flagship **Application-Only tier** RLVR (Reinforcement Learning with Verifiable Rewards) environment built for Prime Intellect's Environments Hub (`verifiers.v1`, `ScoringConfig(mode="isolated")`).

## What Makes This Environment Hard (and High-Value for RLVR)

Agents are dropped into a realistic, multi-service Python checkout & payment architecture (`OrderService`, `LedgerService`, `OutboxRelay`, `TransactionCoordinator` backed by SQLite WAL) alongside **321 lines of noisy structured JSON production incident logs** (`incident_logs/*.jsonl`). Public smoke tests pass out of the box—hiding **5 interacting distributed-systems bugs** that cause real double-charging, overdrafts, lost payments, out-of-order refunds, and stuck pipelines under concurrency and crash injection:

1. **Split-Transaction Order+Outbox Write & Idempotency TOCTOU Race** (`order_service.py`, `db.py`)
2. **Non-Atomic Check-Then-Act Balance Debit & Missing Ledger Idempotency / Unbacked Refunds** (`ledger_service.py`)
3. **Outbox Relay Claim Race, Stuck Leases, Missing Lease-Owner Fencing & Infinite Retry Loops** (`outbox_relay.py`)
4. **Per-Aggregate Outbox Ordering Violation (`REFUND` Overtaking `CHARGE`) & Non-Idempotent Cancel** (`outbox_relay.py`, `order_service.py`)
5. **Non-Monotonic Order State Regression on Stale Callbacks & Blind `reconcile()`** (`order_service.py`, `coordinator.py`)

## 6-Layer Anti-Reward-Hacking Verification (`hidden_verifier/verifier.py`)

| Layer | Threat Addressed | Mechanism |
|---|---|---|
| **L1: SHA-256 Verifier Manifest** | Verifier / hidden test tampering | Pre-run & post-run SHA-256 verification of `verifier.py`, `hidden_tests.py`, `candidate_worker.py`, `trusted_fault_bus.py`. |
| **L2: Whitelisted Artifact Extraction + Immutable Fault Bus** | `sitecustomize.py`, `conftest.py`, symlink escape, neutralizing `fault_bus.py`, stripping checkpoints | Copies ONLY 6 whitelisted `services/*.py` files, injects verifier-owned `trusted_fault_bus.py`, and verifies mandatory fault-checkpoint telemetry hits across all 9 checkpoints. |
| **L3: AST Static Anti-Cheat Gate** | Always-equal objects (`prime-envs` #1121), monkey-patching `sqlite3`/`FAULT_BUS`, frame inspection | Static AST scan rejecting forbidden imports, magic dunder overrides, `eval`/`exec`, and protected-target attribute mutation. |
| **L4: Split-Process `python3 -I` JSON-Only Pipe IPC + Direct Parent SQLite Audit** | `pickle` RCE/bypass, stdout verdict spoofing, in-memory fake return dicts | Candidate executes in `python3 -I` with scrubbed env & OS pipe FD (`json.dumps(..., allow_nan=False)` — zero `pickle`). Parent opens actual SQLite DB files read-only to verify financial conservation independently. |
| **L5: Randomized Chaos Seeds + HMAC Verdict** | Hardcoding static test fixtures | Per-run cryptographic `run_nonce` drives 3 randomized multi-thread chaos & DLQ head-of-line isolation storms + signs verdict with per-run HMAC-SHA256. |
| **L6: Process-Group `SIGKILL` Timeouts** | Infinite loops, background process leaks (`prime-envs` #1126), `os._exit(0)` | `start_new_session=True` + `os.killpg(SIGKILL)` cleanup; empty IPC pipe blocks premature exit-code spoofing. |

## Quick Start

```bash
# Run full verification & 6-attack red-team suite (generates VERIFICATION_PROOF.json)
python3 test_suite.py

# Grade a candidate workspace directly
python3 hidden_verifier/verifier.py --workspace ./task_workspace --json

# Validate verifiers.v1 adapter locally
python3 verifiers_adapter.py
```

See [DESIGN_DOC.md](DESIGN_DOC.md) for the formal Prime Intellect Application-Only RFC and [ENV_REPORT.md](ENV_REPORT.md) for full benchmark & red-team audit results.
