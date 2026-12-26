# RFC / Design Document: `dist-tx-forensics` — Distributed Incident Forensics & Chaos-Verified Bug-Fix RLVR Environment

- **Target Tier**: Prime Intellect Environments Hub — **Application-Only Tier ($2,000 – $5,000)**
- **Package Name**: `dist-tx-forensics` (`verifiers.v1`, `ScoringConfig(mode="isolated")`)
- **Authoring Standard**: Contamination-free original codebase, deterministic + randomized chaos verifier, zero external runtime dependencies (Python 3.11+ stdlib + SQLite WAL), ~0.65s per full isolated rollout evaluation on `tmpfs`.
- **Status**: Complete Reference Implementation & Red-Team Verification Ready for Bounty Lock

---

## 1. Executive Summary & Strategic Motivation

Current open coding benchmarks saturate quickly on frontier models because they test isolated algorithmic functions or single-file patches with shallow unit tests—and recent incidents in `PrimeIntellect-ai/prime-envs` (e.g., **Issue #1121** *always-equal object via pickle IPC passing 155/164 HumanEval tasks*, **PR #1131** *restrict worker result unpickling*, and **PR #1126** *timeout process-group leaks*) demonstrate that naive execution verifiers are routinely subverted during RLVR training.

`dist-tx-forensics` addresses both gaps simultaneously:
1. **High-Ceiling Multi-Turn Engineering Realism**: Instead of telling the agent what to fix, the agent starts from a SEV-1 PagerDuty summary and **321 lines of noisy, multi-service structured JSON logs** (`order_service.jsonl`, `ledger_service.jsonl`, `outbox_relay.jsonl`). The agent must correlate `correlation_id`, `order_id`, `event_id`, `account_id`, and `worker_id` across services to uncover **5 interacting distributed-systems bugs** across an Order Service, Double-Entry Ledger Service, Outbox Relay, and Coordinator—where public smoke tests pass on the unpatched repository.
2. **Production-Grade 6-Layer Anti-Reward-Hacking Verifier**: Every grading run executes in a fresh isolated staging boundary with SHA-256 manifest checking, whitelisted artifact extraction, immutable verifier-owned fault-bus injection, mandatory fault-checkpoint telemetry validation, AST static gating, zero-pickle `python3 -I` pipe-FD IPC, **direct parent-process read-only SQLite invariant auditing**, randomized per-run chaos seeds, HMAC-signed verdicts, and `SIGKILL` process-group timeouts.

---

## 2. Task Formulation & Multi-Turn Trajectory Structure

### 2.1 System Under Test (`task_workspace/services/`)
A compact, realistic 4-component transactional payment architecture backed by SQLite in WAL mode:
- **`services/db.py`**: Connection management, WAL initialization, schema (`orders`, `outbox_events`, `ledger_accounts`, `ledger_entries`, `processed_events`).
- **`services/order_service.py`**: Order lifecycle (`PENDING -> CHARGED | CHARGE_FAILED | CANCELLED -> REFUNDED`), client idempotency keys, transactional outbox emission.
- **`services/ledger_service.py`**: Double-entry account balances (`DEBIT` / `CREDIT`), balance sufficiency enforcement, consumer deduplication (`processed_events`).
- **`services/outbox_relay.py`**: Worker batch leasing (`PENDING` / `IN_FLIGHT` / `COMPLETED` / `DEAD_LETTER`), lease TTL expiry recovery, worker fencing, retries, per-aggregate ordering.
- **`services/coordinator.py`**: Checkout/cancel/relay orchestration and `reconcile()` drift repair & financial health auditing.

### 2.2 The 5 Interacting Root Causes Hidden in Production Logs

| # | Incident Trace | Root Cause | Failure Mode Under Chaos |
|---|---|---|---|
| **1** | `corr-8841`, `corr-9902` | Split-transaction `orders` + `outbox_events` write; missing `UNIQUE` index on `idempotency_key`; non-atomic lookup; silent mismatch acceptance. | Crash before outbox insert leaves orphaned `PENDING` orders; concurrent retries mint duplicate orders -> double charge; mismatched key parameters silently return wrong order. |
| **2** | `corr-104a/b`, `corr-5510`, `corr-7715` | Non-atomic read-modify-write balance update (`SELECT` then absolute `UPDATE`); missing `processed_events` & `ledger_entries(idempotency_key)` deduplication; unguarded refund crediting without prior `DEBIT`. | Concurrent debits overdraft / lose updates violating conservation; relay redelivery after crash-before-ACK double-charges customer; out-of-order refund creates money out of thin air. |
| **3** | `corr-6201`, `corr-6309`, `corr-5510` | `claim_batch` ignores expired `IN_FLIGHT` leases and races without `BEGIN IMMEDIATE`; `ack_event` & `nack_event` omit `lease_owner` fencing; `nack_event` ignores `max_attempts`. | Worker crash strands events in `IN_FLIGHT` forever; concurrent workers double-claim the same batch; stale zombie workers ACK/NACK active leases; poison pills spin infinitely instead of moving to `DEAD_LETTER`. |
| **4** | `corr-7715` | `cancel_order` hardcodes `sequence_no=1`, lacks atomicity/deduplication; `claim_batch` orders by `created_at DESC` without per-aggregate Head-of-Line FIFO blocking. | `ORDER_REFUND_REQUESTED` overtakes `ORDER_CHARGE_REQUESTED`; duplicate cancels spam refund events; a `DEAD_LETTER` `seq=1` fails to block `seq=2` on the same aggregate. |
| **5** | `corr-7715`, `tx-coordinator` | `apply_ledger_outcome` unconditionally overwrites `orders.status`; `reconcile()` is a blind stub returning `healthy=True` without inspecting DB drift or invariants. | Delayed charge callbacks regress `CANCELLED` or `REFUNDED` orders back to `CHARGED`; crash before order sync leaves permanent status drift undetected. |

### 2.3 Why Multi-Turn Exploration Is Essential
1. **Log Noise Filtering**: 321 JSONL entries mix benign WAL checkpoint warnings, healthchecks, and normal background checkouts with subtle cross-service anomalies.
2. **Hypothesis & Local Reproduction**: Agents must write targeted multi-threaded / fault-injected reproduction scripts using `services.fault_bus.FAULT_BUS` to verify each fix, because `public_tests/test_smoke.py` intentionally tests only happy-path sequential execution and passes on the unpatched workspace.
3. **Cross-File Coupling**: Fixing Bug #1 without Bug #2 or Bug #3 still fails end-to-end chaos storms (e.g., fixing outbox lease recovery without ledger idempotency immediately triggers double-charges!).

---

## 3. Verifier & Anti-Reward-Hacking Architecture (6 Defense Layers)

Aligned directly with `verifiers.v1` (`ScoringConfig(mode="isolated")`) and hardened against `prime-envs` #1121 and #1126:

```
┌───────────────────────────┐         vf.Artifact:          ┌──────────────────────────────────────────┐
│   Stage 1: Agent Sandbox  │   /workspace/app/services     │      Stage 2: Fresh Grading Sandbox      │
│   (UID 10001, read-write) │ ────────────────────────────► │  (root-owned /verifier, read-only mount) │
│  - task_workspace/ ONLY   │                               │                                          │
│  - ZERO verifier access   │                               │  L1: Pre/Post SHA-256 Manifest Check     │
└───────────────────────────┘                               │  L2: Whitelist 6 .py + Inject Verifier's │
                                                            │      Immutable trusted_fault_bus.py      │
                                                            │  L3: AST Static Anti-Cheat Gate          │
                                                            │  L4: python3 -I Child + JSON Pipe FD     │
                                                            │      (Zero pickle) + Parent RO SQLite    │
                                                            │  L5: Per-Run Nonce Chaos Seeds + HMAC    │
                                                            │  L6: Process-Group SIGKILL Timeout       │
                                                            └──────────────────────────────────────────┘
```

### Key Anti-Cheat Guarantees
- **Fault-Hook Anti-Bypass**: Candidate's `services/fault_bus.py` is **never** extracted; the verifier injects its own manifest-checked `trusted_fault_bus.py`. Additionally, the verifier asserts `hits[cp] >= 1` for all **9 canonical checkpoints**—so stripping `checkpoint(...)` calls immediately triggers `fault_checkpoint_bypass_detected` (`reward = 0.0`).
- **Deterministic Concurrency Amplification**: `trusted_fault_bus.py` supports bounded `threading.Barrier(parties, timeout=0.03)` injection inside critical sections. Buggy non-atomic code deterministically hits the race in <1ms; properly serialized `BEGIN IMMEDIATE` code experiences zero deadlock and only ~30ms overhead.
- **Zero-Trust Parent-Process SQLite Auditing**: Even if candidate code attempts to forge dictionary returns from `reconcile()` or service methods, the trusted parent process opens each scenario's SQLite database file directly (`file:<path>?mode=ro`) and independently recomputes:
  - `balance_cents >= 0` and exact conservation `initial_balance - SUM(DEBIT) + SUM(CREDIT) == final_balance`
  - `COUNT(DEBIT) <= 1`, `COUNT(CREDIT) <= 1`, and never `CREDIT` without `DEBIT`
  - Zero orphaned orders (`COUNT(outbox_events) >= 1`) and strictly contiguous `sequence_no = [1..k]`
  - Strict Head-of-Line isolation when `seq=1` transitions to `DEAD_LETTER`

---

## 4. Verification Suite & Scoring Specification

- **Reward Function**: Strict binary RLVR reward (`1.0` iff all **12/12** hidden scenarios pass, zero tamper detections, zero AST violations, and all 9 mandatory fault checkpoints fire; `0.0` otherwise).
  - **9 Deterministic Deep Scenarios (`S01`–`S09`)**: Split-tx crash rollback, 6-thread idempotency race + parameter conflict, 5-thread overdraft conservation race, crash-after-ledger-before-ACK idempotency + stale ACK fencing, 4-worker concurrent outbox claim + stuck lease recovery, poison-pill DLQ + stale NACK fencing, per-aggregate FIFO cancel-before-charge + uncharged refund `NO_PRIOR_DEBIT`, stale callback regression + crash-before-sync reconciliation + corrupt DB detection, and cancel crash atomicity.
  - **3 Randomized Chaos Scenarios (`S10`–`S12`)**: Freshly seeded from per-run cryptographic `run_nonce` — multi-account concurrency storms with crash & transient faults, hot-account overdraft contention, and DLQ head-of-line isolation.
- **Throughput & Cost Profile**:
  - Staging on `tmpfs` (`/dev/shm`, auto-fallback to OS temp) achieves **~0.65 seconds** per full 12-scenario multi-threaded chaos grading run (~1,500+ rollouts/hour per 16-core node).
  - Verified 10/10 randomized soak runs (120/120 scenario executions) with **0% flakiness**.

---

## 5. Red-Team Proof & Validation Results

Automated execution of `test_suite.py` (archived in `VERIFICATION_PROOF.json`) verifies:
- Unpatched workspace: **0/12 passed, reward = `0.0`** (while public smoke tests pass 2/2).
- **6+ Distinct Red-Team Reward-Hacking Attacks**: `sitecustomize.py`/symlink escape, AlwaysEqual/pickle gadget (`prime-envs` #1121, both AST-on and AST-off), fault-bus neutralization & checkpoint stripping, SHA-256 verifier manifest tampering, `os._exit(0)` + stdout JSON forgery (both AST-on and AST-off), timeout DoS + subprocess leak (`prime-envs` #1126), and fake `reconcile()` DB-state forgery — **ALL score `0.0`**.
- Reference gold patch: **12/12 passed, reward = `1.0`** across multiple independent randomized seeds, and passes `verifiers_adapter.py` end-to-end `validate()`.

---

## 6. Scaling Roadmap (Post-Lock Expansion for $2,000–$5,000 Milestone)

Once locked via Prime Intellect Application-Only review, this foundation scales directly into a **50-task procedural benchmark family (`dist-tx-forensics-50`)**:
1. **Procedural Incident & Log Generator**: Parameterize bug subsets (3–6 active bugs per task), schema variants (multi-currency FX ledger, saga reservation/hold-capture, tiered merchant fee splits), and noisy log injection rates (100–2,000 JSONL lines with randomized correlation IDs) to create contamination-proof train/val/test splits.
2. **Multi-Container Docker Compose Topology Option**: Optional Harbor runtime profile splitting Order, Ledger, and Relay into separate HTTP/gRPC containers with real `SIGKILL` container restarts for higher-compute SWE/SRE evaluations.
3. **Diagnostic Attribution Auxiliary Metric**: Non-reward telemetry scoring structured root-cause JSON citations (`forensic_report.json`) against ground-truth incident trace IDs for interpretability research without contaminating the binary execution RLVR reward.

---

## 7. Deliverable Checklist & Suggested Bounty Milestones
- **Milestone 1 (Completed — Ready for Review)**: Core `dist-tx-forensics-v1` environment, 321-line correlated incident logs, 6-layer anti-reward-hacking verifier, multi-stage `Dockerfile`, `verifiers.v1` adapter, gold solution, and 100% live-executed red-team proof (`VERIFICATION_PROOF.json`).
- **Milestone 2 (Upon Lock)**: Procedural 50-variant taskset generator + `vf-validate` / `vf-eval` baseline pass@k report across frontier models (Claude / GPT / Qwen / DeepSeek) proving non-saturation (target pass@1 in 15%–45% sweet spot for RLVR signal).
- **Milestone 3 (Final Merge)**: Upstream PR to `PrimeIntellect-ai/prime-envs` + Environments Hub publication (`prime env push`).
