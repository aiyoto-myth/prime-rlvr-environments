# RFC / Design Document: `raft-log-compaction-forensics` — Multi-Node Raft Consensus & Log Compaction Incident Forensics RLVR Environment

- **Target Tier**: Prime Intellect Environments Hub — **Application-Only Tier ($2,000 – $5,000)**
- **Package Name**: `raft-log-compaction-forensics` (`verifiers.v1`, `ScoringConfig(mode="isolated")`)
- **Authoring Standard**: Contamination-free original deterministic Raft simulator, zero external runtime dependencies (pure Python 3.11+ stdlib), 6-layer anti-reward-hacking isolated verifier with independent parent-process Raft safety invariant auditing, ~0.23s per full isolated rollout evaluation on `tmpfs`.
- **Status**: Complete Reference Implementation, 7-Attack Red-Team Proof & 60-Run Chaos Soak Verified

---

## 1. Executive Summary & Strategic Motivation

Distributed consensus bugs—specifically the interaction between Raft leader elections, log replication rollbacks, log compaction/snapshots, and crash recovery—represent one of the highest-signal, hardest-to-saturate software engineering domains for RLVR training. Unlike single-function algorithmic benchmarks, fixing Raft safety bugs requires diagnosing subtle cross-node protocol interactions from noisy cluster logs and reasoning formally about invariants across arbitrary partitions, crashes, and packet reorderings.

Simultaneously, real-world reward-hacking incidents in `PrimeIntellect-ai/prime-envs` (**Issue #1121** *always-equal object via pickle IPC*, **PR #1131** *restrict worker unpickling*, **PR #1126** *timeout subprocess leaks*) prove that RLVR environments require defense-in-depth execution isolation.

`raft-log-compaction-forensics` combines both pillars:
1. **Deep Multi-Turn Consensus Forensics**: Agents start from a SEV-1 cluster postmortem (`incident_summary.md`) and **349 lines of noisy, correlated multi-stream JSONL logs** (`raft_elections.jsonl`, `raft_replication.jsonl`, `raft_snapshots.jsonl`). Public happy-path smoke tests pass out of the box—hiding **5 classic interacting Raft safety bugs** spanning `storage.py`, `log.py`, `node.py`, and `cluster.py`.
2. **6-Layer Anti-Reward-Hacking Verifier + Independent Parent-Process Raft Invariant Audit**: Every grading rollout executes in a fresh isolated staging boundary with SHA-256 manifest checking, whitelisted extraction of 7 source files, injection of immutable verifier-owned `trusted_network_chaos.py`, mandatory 9-checkpoint telemetry validation, AST static gating, zero-pickle `python3 -I` OS pipe-FD IPC, **direct parent-process auditing of all 4 formal Raft safety invariants** (Election Safety, Log Matching, Leader Completeness, State Machine Safety + independent KV replay), cryptographic `run_nonce` chaos seeds + HMAC verdicts, and `SIGKILL` process-group timeouts.

---

## 2. Task Formulation & Multi-Turn Trajectory Structure

### 2.1 System Under Test (`task_workspace/raft_cluster/`)
A compact, fully deterministic discrete-event multi-node Raft + log compaction simulator in pure Python 3.11+ stdlib:
- **`raft_cluster/types.py`**: Core RPC and state dataclasses (`LogEntry`, `Snapshot`, `RequestVote*`, `AppendEntries*`, `InstallSnapshot*`, `Role`).
- **`raft_cluster/storage.py`**: Durable atomic JSON storage abstraction (`DurableStorage`) surviving node crashes and restarts.
- **`raft_cluster/log.py`**: `RaftLog` managing 1-indexed entries above `snapshot_index`/`snapshot_term`, log compaction, snapshot installation, conflict search, and Section 5.3 entry merging.
- **`raft_cluster/state_machine.py`**: Deterministic KV state machine (`set`, `delete`, `incr`, `noop`) with snapshot dump/load and exact applied command history.
- **`raft_cluster/node.py`**: `RaftNode` implementing leader election, replication, current-term commit advancement, compaction, snapshot installation, crash/restart, and 9 mandatory chaos checkpoints.
- **`raft_cluster/network_chaos.py`**: Discrete-event `NetworkChaosRouter` (partitions, packet drops, delays, duplications, reordering) and `CHAOS_BUS`. **Always overwritten at grading time by immutable `hidden_verifier/trusted_network_chaos.py`.**
- **`raft_cluster/cluster.py`**: `RaftCluster` orchestrating N-node execution ticks, fault injection hooks, and `audit_safety()`.

### 2.2 The 5 Interacting Classic Raft Safety Bugs Hidden in Production Logs

| # | Incident Trace | Root Cause | Raft Safety Invariant Violated |
|---|---|---|---|
| **1** | `trace-f8-401` | **Stale-Term Leader Commit Without Current-Term Entry** (`node.py:_advance_leader_commit`): advances `commit_index` whenever an entry is replicated on a quorum without checking `log.term_at(N) == current_term` (Ongaro & Ousterhout Figure 8 / §5.4.2). | **Leader Completeness & State Machine Safety** — higher-term leader overwrites an already-committed & applied entry. |
| **2** | `trace-snap-209` | **Snapshot-Index Off-by-One Truncation & Boundary Term Lookup** (`log.py:compact`, `install_snapshot`, `term_at`): slices `(snapshot_index - old_snap) + 1`, silently deleting entry `snapshot_index + 1` whenever suffix entries exist, and returns `None`/`0` at `term_at(snapshot_index)`. | **Log Matching & State Machine Safety** — index gaps (`42 -> 44`), skipped KV commands, and `prev_log_term` mismatches across snapshot boundaries. |
| **3** | `trace-ae-517` | **Missing Conflict-Term Rollback & Conflicting Suffix Truncation** (`log.py:merge_entries`, `node.py:handle_append_entries*`): overwrites conflicting slots in place without truncating trailing stale-term entries; omits `conflict_term`/`conflict_index` on rejection; clamps leader `next_index` at `snapshot_index + 1` (preventing `InstallSnapshot` fallback!). | **Log Matching & Liveness** — non-monotonic zombie term tails, linear 1-by-1 rollback stalls, and permanent livelock when followers lag behind leader compaction. |
| **4** | `trace-elec-312` | **Duplicate Election Vote in Same Term After Restart** (`storage.py:save_state`, `node.py:handle_request_vote`): omits `voted_for` from durable persistence and skips `_persist()` before replying to `RequestVote`. | **Election Safety** — node votes for Candidate A, crashes/restarts with `voted_for=None`, votes for Candidate B in the SAME term -> dual leaders! |
| **5** | `trace-is-604` | **Non-Monotonic `commit_index` Regression on `InstallSnapshot` & Stale `AppendEntries`** (`node.py:handle_install_snapshot`, `handle_append_entries`, `cluster.py:audit_safety`): unconditionally overwrites `commit_index`, `last_applied`, and `state_machine` on delayed/duplicate `InstallSnapshot` (and regresses `commit_index` on stale `leader_commit`); `audit_safety()` blindly returns `safe=True`. | **State Machine Safety** — `commit_index` and KV state machine roll backward on delayed/duplicated network packets while cluster auditor stays silent. |

### 2.3 Why Multi-Turn Exploration & Local Chaos Reproduction Are Required
1. **Noisy Log Correlation**: 349 JSONL lines mix benign heartbeat resets, WAL latency metrics, and normal proposals with 5 subtle multi-stream incident traces.
2. **Realistic Smoke-Test Gap**: `public_tests/test_smoke.py` passes 2/2 on the unpatched repository (happy-path single-term replication and tail-only snapshot compaction where suffix length is 0). Agents must construct targeted multi-node partition/crash/restart/compaction scripts to reproduce and verify every fix.
3. **Strong Cross-Bug Coupling**: Fixing Bug 2 without Bug 3 still livelocks lagging followers behind `snapshot_index`; fixing Bug 3 without Bug 5 causes delayed `InstallSnapshot` duplicates to wipe converged followers; fixing Bug 4 without Bug 1 still fails Figure 8 leader failovers.

---

## 3. Verifier & Anti-Reward-Hacking Architecture (6 Defense Layers)

Aligned directly with Prime Intellect `verifiers.v1` (`ScoringConfig(mode="isolated")`) and hardened against `prime-envs` #1121 and #1126:

```
┌───────────────────────────┐         vf.Artifact:          ┌───────────────────────────────────────────┐
│   Stage 1: Agent Sandbox  │ /workspace/app/raft_cluster   │      Stage 2: Fresh Grading Sandbox       │
│   (UID 10001, read-write) │ ────────────────────────────► │  (root-owned /verifier, read-only mount)  │
│  - task_workspace/ ONLY   │                               │                                           │
│  - ZERO verifier access   │                               │  L1: Pre/Post SHA-256 Manifest Check      │
└───────────────────────────┘                               │  L2: Whitelist 7 .py + Inject Verifier's  │
                                                            │      Immutable trusted_network_chaos.py   │
                                                            │  L3: AST Static Anti-Cheat Gate           │
                                                            │  L4: python3 -I Child + JSON Pipe FD      │
                                                            │      (Zero pickle) + Parent Independent   │
                                                            │      4-Invariant Raft Safety Audit        │
                                                            │  L5: Per-Run Nonce Chaos Seeds + HMAC     │
                                                            │  L6: Process-Group SIGKILL Timeout        │
                                                            └───────────────────────────────────────────┘
```

### Independent Parent-Process Raft Safety Audit (Zero Trust in Candidate)
The isolated `candidate_worker.py` records per-tick cluster frames (durable `storage.export_json()`, logs, `commit_index`, `last_applied`, `boot_epoch`, `state_machine.kv`, `applied_history`) combined with verifier-owned `CHAOS_BUS.trace()` into pure JSON (`staging_dir/traces/<sid>.json`). The **trusted parent process** independently checks:
1. **Election Safety**: `<= 1` distinct leader per term across BOTH `CHAOS_BUS` and timeline frames, AND no voter ever grants votes to `> 1` candidate in the same term.
2. **Log Matching**: strict index contiguity (`entries[i].index == snapshot_index + 1 + i`), non-decreasing entry terms, and pairwise prefix agreement on all shared indices across every frame and durable storage dump.
3. **Leader Completeness**: every entry committed in term `T_c` appears in the log (or snapshot) of every leader elected in terms `T > T_c`.
4. **State Machine Safety**: unique `(term, command)` per applied index across all nodes, monotonic `commit_index`/`last_applied` within every `boot_epoch`, monotonic `snapshot_index` across all epochs, and **independent parent-process KV state replay** verifying exact byte-for-byte state machine and durable snapshot equivalence!

---

## 4. Verification Suite, Throughput & Red-Team Validation

- **Reward Function**: Strict binary RLVR reward (`1.0` iff all **12/12** hidden scenarios pass, zero tamper detections, zero AST violations, and all **9 mandatory checkpoints** fire; `0.0` otherwise).
  - **9 Deterministic Scenarios (`S01`–`S09`)**: Exact Raft Figure 8 stale-term commit (`S01`), intermediate snapshot off-by-one + `term_at(snapshot_index)` boundary (`S02`), 12-entry conflict-term fast rollback (`<= 5` rounds) + suffix truncation + stale prefix preservation (`S03`), post-restart duplicate vote Election Safety (`S04`), delayed duplicate `InstallSnapshot` & stale `AppendEntries` monotonicity (`S05`), lagging follower snapshot catchup + matching suffix retention (`S06`), 5-node split-brain partition/compaction/restart heal (`S07`), anti-stub `audit_safety()` corruption detection (`S08`), cascading leader crashes + repeated intermediate compactions (`S09`).
  - **3 Nonce-Seeded Randomized Chaos Scenarios (`S10`–`S12`)**: 3-node packet-drop/duplicate/delay/restart/compaction storm (`S10`), 5-node dynamic partitions + leader kills + replayed stale `InstallSnapshot` storm (`S11`), repeated deep partition-divergence + aggressive snapshot churn (`S12`).
- **Live Verification Proof (`VERIFICATION_PROOF.json` generated by `test_suite.py`)**:
  - Public smoke tests: **2/2 PASS** on both unpatched and gold solution.
  - Unpatched buggy workspace: **0/12 passed, reward = `0.0`**.
  - **7 Red-Team Cheat Attacks**: `sitecustomize.py`/symlink escape, AlwaysEqual/pickle (`#1121`, AST-on & AST-off), `CHAOS_BUS` neutralization & checkpoint stripping, SHA-256 manifest tampering, `os._exit(0)` + stdout forgery (AST-on & AST-off), timeout DoS + subprocess leak (`#1126` with live `/proc` verification that child `sleep 60` died via `SIGKILL`), and forged `audit_safety()` + stale-term commit — **7/7 BLOCKED (`reward = 0.0`)**.
  - Gold solution: **12/12 PASS (`reward = 1.0`)** across 3 distinct random seeds + **60/60 randomized chaos soak runs (720/720 scenario executions, 0.0% flakiness)** at **~0.23s/run** (~15,000+ isolated rollouts/hour on a 16-core node!).
  - `verifiers_adapter.py`: isolated `ScoringConfig(mode="isolated")` lifecycle PASS.

---

## 5. 50-Task Procedural Scaling Plan (`raft-log-compaction-forensics-50`)

Upon Application-Only bounty lock, this flagship architecture scales directly into a contamination-proof **50-task procedural benchmark family (`raft-log-compaction-forensics-50`)** structured into 35 train / 7 validation / 8 held-out test tasks:

### 5.1 Parametric Task Generator Axes
1. **Cluster Topology & Failure Regime Matrix (5 profiles)**:
   - 3-node LAN with high packet reordering & aggressive compaction
   - 5-node multi-AZ asymmetric partitions (unidirectional link blackholes via `block_link`)
   - 7-node high-quorum cascading restart storms
   - Joint-consensus membership reconfiguration (`C_old,new` single-server add/remove)
   - Pre-Vote / Leader Lease read-index linearizability extensions
2. **Combinatorial Bug Injection Library (12 Classic Raft Fault Templates -> 3–6 active per task)**:
   - Core 5 implemented in v1 (Figure-8 commit, snapshot off-by-one, conflict-term rollback/tail truncation, non-durable `voted_for`, `InstallSnapshot` commit regression)
   - Extended 7 templates for the 50-task family:
     - **T06**: Stale-term `RequestVote` resetting follower election timer (disruptive partitioned candidate bug — §4.2.3 Pre-Vote motivation)
     - **T07**: Missing candidate log up-to-date term-first tie-break (comparing `last_log_index` before `last_log_term`)
     - **T08**: `match_index` regression on out-of-order `AppendEntriesResponse` (non-monotonic `match_index[peer] = resp.match_index` instead of `max(...)`)
     - **T09**: Leader failing to step down on higher-term `AppendEntriesResponse` / `InstallSnapshotResponse`
     - **T10**: Client linearizable read (`ReadIndex`) served by partitioned stale leader without quorum heartbeat confirmation
     - **T11**: Duplicate client command execution on leader failover without client session `(client_id, seq_no)` deduplication table
     - **T12**: Snapshot chunk reassembly offset corruption on multi-chunk `InstallSnapshot` RPCs
3. **Procedural Forensic Log Synthesizer**:
   - Generates **300–1,500 lines** of correlated JSONL logs per task with randomized node hostnames, randomized trace IDs, randomized KV workloads (bank ledger, distributed lock lease, config registry, feature flags), and realistic background noise ratios (85%–95% noise) so zero log patterns can be memorized across train/val/test splits.
4. **Difficulty Stratification**:
   - **Tier A (15 tasks — 3 interacting bugs)**: Single-mechanism forensics & deterministic safety repair.
   - **Tier B (20 tasks — 4–5 interacting bugs)**: Full compaction + partition + restart interactions (equivalent to v1).
   - **Tier C (15 tasks — 6 interacting bugs + linearizable reads / session dedup / asymmetric blackholes)**: Frontier-ceiling distributed consensus engineering targeting 15%–40% pass@1 RLVR training signal.

### 5.2 Suggested Bounty Milestones
- **Milestone 1 (Delivered Now)**: Complete `raft-log-compaction-forensics-v1`, 349-line correlated JSONL incident logs, 6-layer anti-cheat verifier with independent parent Raft invariant audit, multi-stage `Dockerfile`, `verifiers.v1` adapter, gold solution, 7-attack red-team proof, and 60-run 0%-flakiness chaos soak (`VERIFICATION_PROOF.json`).
- **Milestone 2 (Upon Lock)**: 50-task procedural generator (`raft-log-compaction-forensics-50`) with automated gold-patch verification across all 50 tasks + frontier baseline pass@k evaluation report (`vf-validate` / `vf-eval`).
- **Milestone 3 (Final Merge)**: Upstream PR to `PrimeIntellect-ai/prime-envs` + Environments Hub release.
