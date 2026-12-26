# Anti-Reward-Hacking RLVR Environments Portfolio (`verifiers.v1`)

A clean, zero-dependency, contamination-free showcase of **seven production-hardened RLVR (Reinforcement Learning with Verifiable Rewards) environments** designed for Prime Intellect's Environments Hub (`verifiers.v1`, `ScoringConfig(mode="isolated")`, `vf.Artifact`).

All seven environments directly harden against real-world execution verifier exploits seen in `PrimeIntellect-ai/prime-envs`—including **Issue #1121** (pickle / `AlwaysEqual` object IPC bypass) and **PR #1126** (timeout background process-group leaks)—with **39 / 39 automated red-team anti-cheat attacks** verified at `0.0` reward and **all 7 gold reference solutions** verified at `1.0`.

---

## Environments Overview (2 Flagship Application-Only + 5 Open Access)

| Environment | Target Tier | Problem Domain | Bugs / Complexity | Anti-Cheat Verification | Latency & Stability |
|---|---|---|---|---|---|
| **[`dist-tx-forensics/`](dist-tx-forensics/)** *(Flagship #1)* | **Application-Only ($2,000–$5,000)** | Multi-turn distributed incident forensics across 4 SQLite WAL microservices + **321 lines of noisy JSONL logs** | **5 interacting bugs** (split-tx crash, overdraft TOCTOU, stuck leases, FIFO violation, stale callback regression) | **6-layer verifier, 7/7 red-team attacks = `0.0`** + immutable `trusted_fault_bus.py` + **parent RO SQLite conservation audit** | **~0.37–0.56s/rollout**, **120/120** soak (**0% flakiness**) |
| **[`raft-log-compaction-forensics/`](raft-log-compaction-forensics/)** *(Flagship #2)* | **Application-Only ($2,000–$5,000)** | Multi-node deterministic Raft consensus & snapshot compaction incident forensics + **300+ lines of noisy cluster JSONL logs** | **5 classic Raft safety bugs** (stale-term commit, snapshot off-by-one truncation, conflict rollback, duplicate term vote, commitIndex regression) | **6-layer verifier, 7/7 red-team attacks = `0.0`** + immutable `trusted_network_chaos.py` + **parent Raft safety invariant audit** | **~0.26s/rollout**, **60/60** soak (720 scenarios, **0% flakiness**) |
| **[`acl-policy-patch/`](acl-policy-patch/)** *(Open Access #1)* | **Open Access ($100–$500)** | Deterministic Python RBAC policy engine & tamper-evident hash-chained audit-log security debugging | **4 interacting security bugs** (deny bypass, cyclic role DoS, path traversal, broken audit chain) | **5-layer verifier, 5/5 red-team attacks = `0.0`** | **~0.07s/rollout**, **13/13** hidden cases |
| **[`sql-migration-safety/`](sql-migration-safety/)** *(Open Access #2)* | **Open Access ($100–$500)** | Zero-downtime SQLite schema migration (`v1 -> v2`), crash-safe batched backfill & idempotent rollback | **4 interacting data-integrity bugs** (FK/CHECK loss, offset-skip backfill, `INSERT OR IGNORE` loss, destructive rollback) | **5-layer verifier, 5/5 red-team attacks = `0.0`** + parent SQLite SHA-256 row & FK audit | **~0.06s/rollout**, **13/13** hidden cases |
| **[`tls-cert-chain-debug/`](tls-cert-chain-debug/)** *(Open Access #3)* | **Open Access ($100–$500)** | Pure-Python RFC 5280 / RFC 6125 X.509 v3 certificate chain & TLS hostname verifier (genuine NIST P-256 ECDSA) | **4 crypto/PKI bugs** (SAN/wildcard/IPv6 bypass, intermediate/`not_before` expiry, `is_ca`/`path_len`, untrusted self-signed root) | **5-layer verifier, 5/5 red-team attacks = `0.0`** + verifier-owned P-256 CA signer | **~0.50s/rollout**, **18/18** hidden cases |
| **[`k8s-rbac-policy-audit/`](k8s-rbac-policy-audit/)** *(Open Access #4)* | **Open Access ($100–$500)** | Deterministic Kubernetes RBAC, NetworkPolicy & Admission Webhook privilege-escalation evaluator | **4 cluster-security bugs** (wildcard inheritance, `bind`/`escalate`/`impersonate` chains, egress bypass, init/ephemeral container PodSecurity bypass) | **5-layer verifier, 5/5 red-team attacks = `0.0`** + per-run randomized cluster graphs | **<0.2s/rollout**, **3/3** random seeds = `1.0` |
| **[`http-proxy-smuggle-fix/`](http-proxy-smuggle-fix/)** *(Open Access #5)* | **Open Access ($100–$500)** | Deterministic reverse-proxy HTTP/1.1 parser & forwarder (RFC 9112 request smuggling defense) | **4 HTTP security bugs** (CL.TE/TE.CL desync, conflicting `Content-Length`, CRLF/obs-fold injection, hop-by-hop & `X-Forwarded-For` trust bypass) | **5-layer verifier, 5/5 red-team attacks = `0.0`** + per-run randomized framing cases | **<0.2s/rollout**, **18/18** hidden cases |

---

## Formal RFCs / Design Documents (Application-Only Track)

- **[`dist-tx-forensics/DESIGN_DOC.md`](dist-tx-forensics/DESIGN_DOC.md)** — Distributed microservices incident forensics RFC + 50-task procedural scaling plan.
- **[`raft-log-compaction-forensics/DESIGN_DOC.md`](raft-log-compaction-forensics/DESIGN_DOC.md)** — Raft consensus & snapshot compaction forensics RFC + 50-task procedural scaling plan.

---

## Quick Local Verification (Python 3.11+ Stdlib Only — Zero External Dependencies)

```bash
cd dist-tx-forensics && python3 test_suite.py && python3 verifiers_adapter.py
cd ../raft-log-compaction-forensics && python3 test_suite.py && python3 verifiers_adapter.py
cd ../acl-policy-patch && python3 test_anti_cheat.py && python3 verifiers_adapter.py
cd ../sql-migration-safety && python3 test_suite.py && python3 verifiers_adapter.py
cd ../tls-cert-chain-debug && python3 test_suite.py && python3 verifiers_adapter.py
cd ../k8s-rbac-policy-audit && python3 test_suite.py && python3 verifiers_adapter.py
cd ../http-proxy-smuggle-fix && python3 test_suite.py && python3 verifiers_adapter.py
```

Every environment ships multi-stage `Dockerfile`s (`agent-sandbox` UID `10001` vs. isolated `grading-sandbox`), `pyproject.toml` (`hatchling`), `verifiers_adapter.py`, and machine-readable `VERIFICATION_PROOF.json`.
