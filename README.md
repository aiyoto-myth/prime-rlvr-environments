# Anti-Reward-Hacking RLVR Environments Portfolio (`verifiers.v1`)

A clean, zero-dependency, contamination-free showcase of **four production-hardened RLVR (Reinforcement Learning with Verifiable Rewards) environments** designed for Prime Intellect's Environments Hub (`verifiers.v1`, `ScoringConfig(mode="isolated")`, `vf.Artifact`).

All four environments directly harden against real-world execution verifier exploits seen in `PrimeIntellect-ai/prime-envs`—including **Issue #1121** (pickle / `AlwaysEqual` object IPC bypass) and **PR #1126** (timeout background process-group leaks)—with **22 automated red-team anti-cheat tests** all verified at `0.0` reward and all 4 reference solutions verified at `1.0`.

---

## Environments Overview

| Environment | Target Tier | Problem Domain | Bugs / Complexity | Anti-Cheat Verification | Latency & Stability |
|---|---|---|---|---|---|
| **[`dist-tx-forensics/`](dist-tx-forensics/)** *(Flagship)* | **Application-Only ($2,000–$5,000)** | Multi-turn distributed incident forensics across 4 SQLite WAL microservices + **321 lines of noisy correlated JSONL logs** | **5 interacting distributed-systems bugs** (split-tx crash, overdraft TOCTOU, stuck leases & fencing, per-aggregate FIFO violation, stale callback regression) | **6-layer verifier, 7 red-team attacks blocked** (incl. #1121 AST-on/off, #1126 child-process SIGKILL proof, immutable `trusted_fault_bus.py` + 9 checkpoint hits, **parent RO SQLite conservation audit**) | **~0.37s–0.56s / rollout**, **120/120** randomized chaos soak (**0% flakiness**) |
| **[`acl-policy-patch/`](acl-policy-patch/)** *(Open Access #1)* | **Open Access ($100–$500)** | Deterministic Python RBAC policy engine & tamper-evident hash-chained audit-log security debugging | **4 interacting security bugs** (explicit deny bypass, cyclic role graph DoS & conditional edge leakage, path traversal, broken audit chain verification) | **5-layer verifier, 5 red-team attacks blocked** (SHA-256 manifest tamper, `sitecustomize`/test overwrite, hardcoded stdout spoofing, hidden-path probing, #1121 `AlwaysEqual`/monkeypatch, `os._exit(0)` + timeout DoS) | **~0.07s / rollout**, **13/13** deterministic + randomized hidden tests |
| **[`sql-migration-safety/`](sql-migration-safety/)** *(Open Access #2)* | **Open Access ($100–$500)** | Zero-downtime SQLite schema migration (`v1 -> v2`), crash-safe batched backfill, unique index transition & idempotent rollback | **4 interacting data-integrity bugs** (FK/CHECK loss, pagination offset-skip + partial crash corruption, `INSERT OR IGNORE` silent row drop, destructive rollback) | **5-layer verifier, 5 red-team attacks blocked** + **parent-process direct SQLite SHA-256 row conservation & `PRAGMA foreign_key_check` audit** | **~0.06s / rollout**, **13/13** (10 det + 3 rand) |
| **[`tls-cert-chain-debug/`](tls-cert-chain-debug/)** *(Open Access #3)* | **Open Access ($100–$500)** | Pure-Python RFC 5280 / RFC 6125 X.509 v3 certificate chain & TLS hostname verifier with genuine NIST P-256 ECDSA | **4 interacting crypto/PKI bugs** (SAN/wildcard/IPv6 bypass, intermediate & `not_before` expiry bypass, `is_ca`/`keyCertSign`/`path_len` bypass, untrusted self-signed root bypass) | **5-layer verifier, 5 red-team attacks blocked** + independent verifier-owned P-256 CA signer with per-run fresh 256-bit keypairs | **~0.50s / rollout**, **18/18** (14 det + 4 rand) |

---

## Formal RFC / Design Document (Application-Only Track)

- **[`dist-tx-forensics/DESIGN_DOC.md`](dist-tx-forensics/DESIGN_DOC.md)** — Complete Prime Intellect Application-Only RFC covering system architecture, the 5 log-correlated root causes, the 6-layer anti-reward-hacking threat model, red-team proof summary, and the **50-task procedural benchmark scaling roadmap**.
- **[`dist-tx-forensics/ENV_REPORT.md`](dist-tx-forensics/ENV_REPORT.md)** — Live execution benchmark & red-team verification matrix.

---

## 6-Layer Anti-Reward-Hacking Architecture

| Layer | Threat Neutralized | Implementation |
|---|---|---|
| **L1: SHA-256 Manifest Integrity** | Verifier / hidden-test tampering | Pre- and post-run SHA-256 digest checks on all verifier scripts (`manifest.sha256.json`). |
| **L2: Whitelisted Artifact Extraction** | `sitecustomize.py`, `conftest.py`, symlink escapes, modifying public tests or `fault_bus.py` | Extracts **only** whitelisted candidate `.py` modules into a fresh temp staging dir; in `dist-tx-forensics`, overwrites `fault_bus.py` with verifier-owned `trusted_fault_bus.py` and enforces hits on all 9 checkpoints. |
| **L3: AST Static Anti-Cheat Gate** | `AlwaysEqual` dunders (`__eq__`, `__reduce__`), stdlib/SQLite monkeypatching, `inspect`/`os._exit` | Static AST inspection before candidate execution (and independently proven non-bypassable even with AST disabled via L4). |
| **L4: Zero-Pickle `python3 -I` Pipe-FD IPC + Parent DB Audit** | `prime-envs` #1121 pickle gadgets, stdout JSON forgery, forged in-memory return values | Candidate runs in `python3 -I` with scrubbed env over a dedicated OS pipe FD (`json.dumps(..., allow_nan=False)`). In `dist-tx-forensics`, the trusted parent independently audits SQLite `.db` files read-only. |
| **L5: Per-Run Nonce Chaos Seeds + HMAC Verdict** | Hardcoding static test fixtures | Fresh cryptographic `run_nonce` drives randomized vectors/chaos storms and signs verdicts with per-run HMAC-SHA256. |
| **L6: Process-Group `SIGKILL` Timeouts** | Infinite loops, `os._exit(0)`, leaked child processes (`prime-envs` #1126) | `start_new_session=True` + `os.killpg(..., SIGKILL)` cleanup; empty IPC envelope catches premature exit-code spoofing. |

---

## Quick Local Verification (Zero External Dependencies — Python 3.11+ Stdlib Only)

```bash
# 1. Verify Flagship Environment: dist-tx-forensics (7 red-team attacks + 12/12 chaos runs + adapter check)
cd dist-tx-forensics && python3 test_suite.py && python3 verifiers_adapter.py

# 2. Verify Open Access #1: acl-policy-patch (5 red-team attacks + 13/13 hidden cases + adapter check)
cd ../acl-policy-patch && python3 test_anti_cheat.py && python3 verifiers_adapter.py

# 3. Verify Open Access #2: sql-migration-safety (5 red-team attacks + 13/13 hidden cases + adapter check)
cd ../sql-migration-safety && python3 test_suite.py && python3 verifiers_adapter.py

# 4. Verify Open Access #3: tls-cert-chain-debug (5 red-team attacks + 18/18 hidden cases + adapter check)
cd ../tls-cert-chain-debug && python3 test_suite.py && python3 verifiers_adapter.py
```

All four environments ship multi-stage `Dockerfile`s (`agent-sandbox` unprivileged UID `10001` with zero verifier access vs. hardened `grading-sandbox`) and `pyproject.toml` (`hatchling`, targeting `verifiers>=0.5.3.dev1`).

---

## Repository Structure

```text
prime_portfolio_repo/
├── README.md
├── .gitignore
├── acl-policy-patch/
│   ├── Dockerfile
│   ├── README.md
│   ├── VERIFICATION_PROOF.json
│   ├── pyproject.toml
│   ├── test_anti_cheat.py
│   ├── verifiers_adapter.py
│   ├── task_workspace/         # Unpatched RBAC + audit-log repo & public smoke tests
│   ├── reference_solution/     # Gold patch (scores 1.0)
│   └── hidden_verifier/        # Isolated verifier, hidden tests, worker, SHA-256 manifest
└── dist-tx-forensics/
    ├── DESIGN_DOC.md           # Formal Prime Intellect Application-Only RFC ($2k-$5k)
    ├── ENV_REPORT.md           # Engineering & benchmark report
    ├── Dockerfile
    ├── README.md
    ├── VERIFICATION_PROOF.json
    ├── pyproject.toml
    ├── test_suite.py
    ├── verifiers_adapter.py
    ├── task_workspace/         # 4 SQLite WAL services + 321-line JSONL incident logs + smoke tests
    ├── reference_solution/     # Gold patch (scores 1.0 across 120/120 soak runs)
    └── hidden_verifier/        # 6-layer verifier, immutable trusted_fault_bus, SHA-256 manifest
```
