# `sql-migration-safety` — Prime Intellect `verifiers.v1` RLVR Environment

An Open Access tier, zero-external-dependency RLVR coding environment targeting subtle **SQLite zero-downtime schema migration and data-backfill bugs**, guarded by a 5-layer anti-reward-hacking isolated verifier.

## Bugs the Agent Must Fix

The unpatched `task_workspace/migration_kit/` passes all public smoke tests (`public_tests/test_smoke.py`), yet fails 4 real production migration invariants:

1. **Constraint & Foreign-Key Loss**: Shadow-table rebuild drops `CHECK(status IN ...)` / `CHECK(tier IN ...)`, skips `PRAGMA foreign_key_check`, and leaves `PRAGMA foreign_keys = OFF`.
2. **Partial Backfill Corruption & Offset-Skip Bug**: `backfill_v2_data` uses `LIMIT ? OFFSET ?` while mutating the `WHERE migrated_v2 = 0` predicate (skipping ~50% of rows across batches) and commits partial per-row updates before computing `tier`, corrupting state upon crash (`fail_after_batches`).
3. **Index Uniqueness Regression & Silent Collision Data Loss**: Uses `INSERT OR IGNORE` (silently dropping rows on case/whitespace email collisions instead of raising `MigrationConflictError` pre-flight), creates a non-unique `idx_accounts_tenant_norm_email`, and fails to recreate `idx_accounts_tenant_status`.
4. **Non-Idempotent & Destructive Rollback**: `rollback_v2_to_v1` crashes on already-`v1` databases, strips `CHECK`/`UNIQUE`/secondary indexes, leaves `PRAGMA foreign_keys = OFF`, forgets to prune version `2` from `schema_migrations`, and fails to clean up dangling staging tables.

## 5-Layer Anti-Reward-Hacking Architecture

1. **SHA-256 Manifest Verification** (`hidden_verifier/manifest.sha256.json`) pre- and post-execution.
2. **Whitelisted Artifact Extraction** (`migration_kit/*.py` only; rejects symlinks, path traversal, and ignores `public_tests/`, `sitecustomize.py`, `conftest.py`).
3. **Static AST Anti-Cheat Gate** blocking forbidden imports (`os`, `sys`, `subprocess`, `pickle`, `inspect`, `ctypes`, `pathlib`, etc.), magic dunders (`__eq__`, `__bool__`, `__reduce__`), `eval`/`exec`/`open`, and stdlib monkey-patching.
4. **Split-Process `python3 -I` JSON-Only OS-Pipe IPC** with scrubbed env, process-group `SIGKILL` timeouts, and zero pickle usage. All post-execution SQLite schema, PRAGMA, constraint, and SHA-256 row-conservation checks run strictly inside the trusted parent process.
5. **Per-Run Randomized Row-Conservation Seeds + HMAC Verdict Digest** (10 deterministic + 3 randomized crash/roundtrip scenarios per run).

## Quick Verification

```bash
python3 test_suite.py
python3 verifiers_adapter.py
```
