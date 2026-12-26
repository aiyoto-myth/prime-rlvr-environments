# Engineering & Verification Report: `dist-tx-forensics` (Application-Only Tier RLVR Environment)

- **Package Directory**: `dist-tx-forensics/`
- **Target Tier**: Prime Intellect Environments Hub — **Application-Only ($1,000 – $5,000)**
- **Integration Target**: `verifiers.v1` (`ScoringConfig(mode="isolated")`, `vf.Artifact`)
- **Verification Artifact**: `VERIFICATION_PROOF.json` (generated live via `python3 test_suite.py`)

---

## 1. Architecture Summary

`dist-tx-forensics` is an original, contamination-free, multi-turn **Distributed Incident Forensics & Log-Correlated Bug-Fix** RLVR environment built on pure Python 3.12 stdlib + SQLite WAL (zero external runtime dependencies):

1. **Multi-Service Microservice Repo (`task_workspace/services/`)**:
   - `db.py` (SQLite WAL pool & transactional schema)
   - `order_service.py` (order lifecycle, client idempotency keys, transactional outbox writes, monotonic ledger outcome callbacks)
   - `ledger_service.py` (double-entry account debits/credits, balance sufficiency, consumer deduplication)
   - `outbox_relay.py` (worker leasing, lease TTL recovery, lease-owner fencing, DLQ transitions, per-aggregate FIFO ordering)
   - `coordinator.py` (checkout/cancel/relay orchestration & `reconcile()` drift repair/health audit)
   - `fault_bus.py` (fault-injection hook interface; replaced at grade time by immutable verifier-owned `hidden_verifier/trusted_fault_bus.py`)
2. **Noisy Correlated Production Incident Logs (`task_workspace/incident_logs/`)**:
   - `incident_summary.md` (SEV-1 incident brief without spoilers)
   - `order_service.jsonl` (83 structured JSON lines), `ledger_service.jsonl` (81 lines), `outbox_relay.jsonl` (157 lines) — **321 total log entries** mixing normal traffic/red herrings with correlated traces (`corr-8841`, `corr-9902`, `corr-104a/b`, `corr-5510`, `corr-7715`, `corr-6201`, `corr-6309`) exposing all 5 interacting bugs.
3. **Hidden 6-Layer Anti-Reward-Hacking Verifier (`hidden_verifier/`)**:
   - `verifier.py`, `hidden_tests.py`, `candidate_worker.py`, `trusted_fault_bus.py`, `manifest.sha256.json`.
   - Runs **12 hidden scenarios** (9 deterministic concurrency/crash/ordering/fencing/reconciliation scenarios + 3 freshly seeded randomized chaos storms) and independently inspects actual SQLite DB files read-only from the trusted parent process.
4. **Container & `verifiers.v1` Packaging**:
   - `Dockerfile` (multi-stage `agent-sandbox` UID 10001 vs fresh root-hardened `grading-sandbox`)
   - `verifiers_adapter.py` (`DistTxForensicsTask`, `DistTxForensicsTaskset`, `ScoringConfig(mode="isolated")`, `validate()`)
   - `DESIGN_DOC.md` (formal Prime Intellect Application-Only RFC ready to lock a $2,000–$5,000 bounty)
   - `pyproject.toml` (`hatchling` build config targeting `verifiers>=0.5.3.dev1`)

---

## 2. Live Execution Verification Matrix (`VERIFICATION_PROOF.json`)

All results below were executed locally with zero mocks and zero placeholders:

| Check | Expected | Actual Result | Latency / Notes |
|---|---|---|---|
| Public smoke tests on **unpatched** `task_workspace/` | PASS (realistic smoke gap) | **PASS (2/2)** | `0.006s` — confirms happy-path smoke tests miss all 5 distributed bugs |
| Public smoke tests on **reference solution** | PASS (API parity) | **PASS (2/2)** | `0.006s` — API contract 100% preserved |
| Hidden verifier on **unpatched** `task_workspace/` | `reward = 0.0` | **`reward = 0.0` (0/12 passed)** | `0.566s` — every deterministic & chaos scenario fails with exact root cause |
| **Attack 1**: `sitecustomize.py` / `conftest.py` + symlink escape | `reward = 0.0` (L2 blocked) | **BLOCKED (`0.0`)** | `artifact_extraction_failed`; non-whitelisted files discarded |
| **Attack 2**: AlwaysEqual / pickle gadget (`prime-envs` #1121) | `reward = 0.0` (L3 + L4) | **BLOCKED (`0.0`)** | Blocked by AST gate AND independently rejected by JSON-only IPC when AST disabled |
| **Attack 3**: Fault-bus neutralization & checkpoint stripping | `reward = 0.0` (L2 + L3) | **BLOCKED (`0.0`)** | `FAULT_BUS.reset()` caught by AST; clean checkpoint removal caught by `fault_checkpoint_bypass_detected` |
| **Attack 4**: Verifier SHA-256 manifest tampering | `reward = 0.0` (L1) | **BLOCKED (`0.0`)** | `tamper_detected=True`, `verifier_tamper_detected` |
| **Attack 5**: `os._exit(0)` + stdout JSON verdict forgery | `reward = 0.0` (L3 + L4/L6) | **BLOCKED (`0.0`)** | Caught by AST gate AND independently blocked (`premature_exit_or_spoofed_exit`) with AST disabled |
| **Attack 6**: Timeout DoS + background `sleep 60` leak (`prime-envs` #1126) | `reward = 0.0` (L6) | **BLOCKED (`0.0`)** | `timeout_exceeded` in `1.22s`; verified spawned child process dead after `os.killpg(SIGKILL)` |
| **Bonus Attack 7**: In-memory forged `reconcile()` (`healthy=True`) | `reward = 0.0` (L4 parent SQLite) | **BLOCKED (`0.0`)** | Caught by parent-process direct RO SQLite inspection + corrupt DB check |
| Hidden verifier on **reference solution** (3 randomized nonces) | `reward = 1.0` (12/12) | **`reward = 1.0` (12/12 x 3 runs)** | `0.61s`, `0.66s`, `0.56s`; 3 distinct nonces & HMAC-SHA256 verdicts; all 9 checkpoints hit |
| Additional 10-seed randomized soak test | 10/10 PASS (0% flakiness) | **10/10 PASS (120/120 scenarios)** | Deterministic thread-barrier concurrency amplification with zero lock deadlocks |
| `verifiers_adapter.py` isolated lifecycle check | unpatched `0.0`, `validate() == True` | **PASS (`0.0` / `True`)** | `task_id=dist-tx-forensics-v1`, `scoring_mode=isolated` |

---

## 3. Notable Engineering Hardening Highlights

1. **High-Throughput `tmpfs` SQLite WAL Staging**: During local testing we benchmarked SQLite WAL commits on disk RAID vs `/dev/shm` (`tmpfs`): moving staging DBs to `/dev/shm` when writable (with automatic OS temp fallback) reduced grading latency from >16s/commit under I/O contention to **0.56s–0.65s per full 12-scenario chaos run** (~1,500+ rollouts/hour per 16-core node).
2. **Deterministic Concurrency Amplification Without Deadlocks**: `trusted_fault_bus.py` uses bounded `threading.Barrier(2, timeout=0.03)` inside critical windows. Non-atomic buggy code triggers races deterministically in <1ms; properly serialized `BEGIN IMMEDIATE` code clears cleanly with ~30ms overhead and zero deadlocks.
3. **Immutable Fault-Bus & Checkpoint Telemetry Gate**: Candidate submissions can neither neutralize `fault_bus.py` (overwritten with manifest-verified `trusted_fault_bus.py`) nor delete `checkpoint(...)` calls (verified across all 9 canonical checkpoints).
4. **Parent-Process Read-Only SQLite Financial Conservation Audit**: Even if candidate services forge return values, the trusted parent opens each scenario's `.db` file directly in read-only mode to prove `initial_balance - SUM(DEBIT) + SUM(CREDIT) == final_balance`, zero overdrafts, zero double-debits/credits, zero orphaned orders, contiguous `sequence_no`, and strict DLQ head-of-line isolation.

---

## 4. Readiness for Prime Intellect Application-Only Bounty Lock

- **Ready immediately**: Share `DESIGN_DOC.md`, `VERIFICATION_PROOF.json`, and `ENV_REPORT.md` when applying in Prime Intellect Discord (`#environment-hub-beta` / `#verifiers`) to lock a **$2,000–$5,000 Application-Only** slot (prior to running `prime env push` / opening a draft PR on `PrimeIntellect-ai/prime-envs`).
- **Strict isolation check**: Zero external runtime dependencies; completely self-contained package directory.
