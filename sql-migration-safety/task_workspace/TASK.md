# Task: `sql-migration-safety` — Zero-Downtime SQLite Schema Migration & Backfill Repair

## Background

`migration_kit` manages online SQLite schema upgrades (`v1 -> v2`), batched data backfills, and safe rollbacks (`v2 -> v1`) for a multi-tenant billing ledger containing `accounts` and `ledger_entries`.

Public smoke tests pass, but staging rehearsals surfaced four subtle data-integrity and operational failures during zero-downtime table rebuilds, batched backfills, index transitions, and rollbacks.

## Requirements

Fix all bugs inside `migration_kit/` (`__init__.py`, `schema.py`, `migrator.py`, `backfill.py`) so that:

1. **Constraint & Foreign-Key Preservation (`migrate_v1_to_v2`)**:
   - The shadow-table rebuild from `v1` to `v2` adds:
     - `normalized_email TEXT NOT NULL`
     - `tier TEXT NOT NULL DEFAULT 'standard' CHECK(tier IN ('standard', 'pro', 'enterprise'))`
     - `migrated_v2 INTEGER NOT NULL DEFAULT 0 CHECK(migrated_v2 IN (0, 1))`
   - All `v1` constraints on `accounts` MUST remain enforced after migration:
     - `status TEXT NOT NULL CHECK(status IN ('active', 'suspended', 'closed'))`
     - `ledger_entries.account_id REFERENCES accounts(id) ON DELETE RESTRICT` must remain intact and active.
   - `PRAGMA foreign_keys` MUST be restored to `ON` (`1`) before returning (even if an error occurs), and `PRAGMA foreign_key_check` MUST be verified empty prior to finalizing the migration.
   - `migrate_v1_to_v2(conn)` must be idempotent: re-running it on an already-`v2` database succeeds cleanly without data mutation or error.

2. **Crash-Safe, Complete Batched Backfill (`backfill_v2_data`)**:
   - `backfill_v2_data(conn, batch_size=50, fail_after_batches=None)` must backfill every row with `migrated_v2 = 0` in ascending `id` order using batches of size `batch_size`:
     - `normalized_email = email.strip().lower()`
     - `tier`:
       - `'enterprise'` if `balance_cents >= 100_000`
       - `'pro'` if `10_000 <= balance_cents < 100_000`
       - `'standard'` if `balance_cents < 10_000`
     - `migrated_v2 = 1`
   - Must NOT skip rows when iterating across batches (keyset pagination or draining `WHERE migrated_v2 = 0 ORDER BY id LIMIT ?` without shifting `OFFSET`).
   - Each batch must commit atomically so a simulated crash (`fail_after_batches` raising `BackfillInterruptedError`) never leaves partially updated rows, and re-running `backfill_v2_data` resumes cleanly until 100% of rows have `migrated_v2 = 1`.
   - Returns a dict: `{"batches_completed": int, "rows_updated": int, "remaining_rows": int}`.

3. **Pre-Flight Collision Safety & Unique Index Enforcement (`migrate_v1_to_v2` / `ensure_v2_indexes`)**:
   - Before modifying any tables, detect any `(tenant_id, lower(trim(email)))` collision across `accounts`. If any collision exists, raise `MigrationConflictError` WITHOUT mutating the database, dropping any rows, altering `schema_migrations`, or leaving shadow tables (`accounts_new`) behind.
   - Copy 100% of rows without `INSERT OR IGNORE` (strict row conservation).
   - Enforce `UNIQUE` on `(tenant_id, normalized_email)` via `UNIQUE INDEX idx_accounts_tenant_norm_email ON accounts(tenant_id, normalized_email)`.
   - Preserve secondary indexes `idx_accounts_tenant_status` on `accounts(tenant_id, status)` and `idx_ledger_account_created` on `ledger_entries(account_id, created_at)`.

4. **Idempotent, Lossless Rollback (`rollback_v2_to_v1`)**:
   - Safely reverts `v2` schema back to `v1` (removing `normalized_email`, `tier`, `migrated_v2`, and `idx_accounts_tenant_norm_email`) while preserving 100% of `accounts` and `ledger_entries` rows, exact `balance_cents`, `CHECK(status IN ('active', 'suspended', 'closed'))`, `UNIQUE(tenant_id, email)`, `idx_accounts_tenant_status`, and `ledger_entries` `ON DELETE RESTRICT` foreign keys.
   - Removes version `2` from `schema_migrations` so `get_schema_version(conn) == 1`.
   - Cleans up any leftover staging tables (`accounts_new`, `accounts_v1_rollback`) if present.
   - Calling `rollback_v2_to_v1(conn)` when already on `v1` (or calling it repeatedly) must be a clean, lossless no-op returning `{"rolled_back": False, "version": 1, "rows_preserved": <count>}` (or `rolled_back: True` when transitioning from `v2` to `v1`).
   - Full roundtrips (`v1 -> v2 -> backfill -> rollback v1 -> v2 -> backfill`) must conserve every row and constraint.

## Constraints

- Only edit files under `migration_kit/`.
- Use Python standard library (`sqlite3`, etc.) only. Do not use `os`, `sys`, `subprocess`, `open`, or monkey-patch stdlib modules.
- Run `python3 -m unittest discover -s public_tests -v` to check the public smoke tests.
