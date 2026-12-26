"""Online shadow-table SQLite schema migration and idempotent rollback (REFERENCE)."""

from __future__ import annotations

import sqlite3
from typing import Any

from .schema import V1_CHECKSUM, V2_CHECKSUM, get_schema_version, get_table_columns


class MigrationError(RuntimeError):
    """Base error for schema migration failures."""


class MigrationConflictError(MigrationError):
    """Raised when pre-flight data invariants block a safe migration."""


def ensure_v2_indexes(conn: sqlite3.Connection) -> None:
    """Create and preserve all required v2 indexes with strict uniqueness enforcement."""
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_tenant_norm_email
            ON accounts(tenant_id, normalized_email)
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_accounts_tenant_status
            ON accounts(tenant_id, status)
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_ledger_account_created
            ON ledger_entries(account_id, created_at)
        """
    )


def _check_email_collisions(conn: sqlite3.Connection) -> list[tuple[str, str, int]]:
    """Return any (tenant_id, lower(trim(email)), cnt) collisions before schema mutation."""
    rows = conn.execute(
        """
        SELECT tenant_id, lower(trim(email)) AS norm_email, COUNT(*) AS cnt
        FROM accounts
        GROUP BY tenant_id, lower(trim(email))
        HAVING COUNT(*) > 1
        """
    ).fetchall()
    return [(str(r[0]), str(r[1]), int(r[2])) for r in rows]


def migrate_v1_to_v2(conn: sqlite3.Connection) -> dict[str, Any]:
    """Safely migrate schema v1 -> v2 with full constraint, FK, and row conservation."""
    conn.execute("PRAGMA busy_timeout = 5000")

    cols = set(get_table_columns(conn, "accounts"))
    if get_schema_version(conn) >= 2 and {"normalized_email", "tier", "migrated_v2"}.issubset(cols):
        with conn:
            conn.execute("DROP TABLE IF EXISTS accounts_new")
            ensure_v2_indexes(conn)
        conn.execute("PRAGMA foreign_keys = ON")
        count = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
        return {"migrated": False, "version": 2, "rows_migrated": count}

    # Pre-flight collision detection BEFORE any DDL or table mutation.
    collisions = _check_email_collisions(conn)
    if collisions:
        conn.execute("PRAGMA foreign_keys = ON")
        first = collisions[0]
        raise MigrationConflictError(
            f"Normalized email collision detected for tenant={first[0]!r}, "
            f"normalized_email={first[1]!r} (count={first[2]}); aborting migration cleanly."
        )

    expected_count = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])

    if conn.in_transaction:
        conn.commit()

    # PRAGMA foreign_keys must be toggled outside an active transaction in SQLite.
    conn.execute("PRAGMA foreign_keys = OFF")
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DROP TABLE IF EXISTS accounts_new")
            conn.execute(
                """
                CREATE TABLE accounts_new (
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    email TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active', 'suspended', 'closed')),
                    balance_cents INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    normalized_email TEXT NOT NULL,
                    tier TEXT NOT NULL DEFAULT 'standard'
                        CHECK(tier IN ('standard', 'pro', 'enterprise')),
                    migrated_v2 INTEGER NOT NULL DEFAULT 0
                        CHECK(migrated_v2 IN (0, 1))
                )
                """
            )

            # Strict INSERT (never INSERT OR IGNORE) so row loss is impossible.
            conn.execute(
                """
                INSERT INTO accounts_new (
                    id, tenant_id, email, status, balance_cents, created_at,
                    normalized_email, tier, migrated_v2
                )
                SELECT
                    id, tenant_id, email, status, balance_cents, created_at,
                    lower(trim(email)), 'standard', 0
                FROM accounts
                """
            )

            copied_count = int(conn.execute("SELECT COUNT(*) FROM accounts_new").fetchone()[0])
            if copied_count != expected_count:
                raise MigrationError(
                    f"Row conservation check failed: expected {expected_count}, copied {copied_count}"
                )

            conn.execute("DROP TABLE accounts")
            conn.execute("ALTER TABLE accounts_new RENAME TO accounts")

            ensure_v2_indexes(conn)

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise MigrationError(f"Foreign key integrity violation after rebuild: {fk_violations}")

            conn.execute(
                """
                INSERT OR REPLACE INTO schema_migrations (version, name, applied_at, checksum)
                VALUES (2, 'v2_normalized_email_and_tier', '2026-02-01T00:00:00Z', ?)
                """,
                (V2_CHECKSUM,),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.execute("PRAGMA foreign_keys = ON")

    rows_migrated = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
    return {"migrated": True, "version": 2, "rows_migrated": rows_migrated}


def rollback_v2_to_v1(conn: sqlite3.Connection) -> dict[str, Any]:
    """Idempotently and losslessly revert schema v2 back to v1."""
    conn.execute("PRAGMA busy_timeout = 5000")

    cols = set(get_table_columns(conn, "accounts"))
    has_v2_cols = bool({"normalized_email", "tier", "migrated_v2"} & cols)
    current_ver = get_schema_version(conn)

    if not has_v2_cols and current_ver <= 1:
        # Clean up any stale staging tables left by interrupted runs and ensure v1 indexes.
        with conn:
            conn.execute("DROP TABLE IF EXISTS accounts_new")
            conn.execute("DROP TABLE IF EXISTS accounts_v1_rollback")
            conn.execute("DROP INDEX IF EXISTS idx_accounts_tenant_norm_email")
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_accounts_tenant_status
                    ON accounts(tenant_id, status)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_ledger_account_created
                    ON ledger_entries(account_id, created_at)
                """
            )
        conn.execute("PRAGMA foreign_keys = ON")
        rows_preserved = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
        return {"rolled_back": False, "version": 1, "rows_preserved": rows_preserved}

    expected_count = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])

    if conn.in_transaction:
        conn.commit()

    conn.execute("PRAGMA foreign_keys = OFF")
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DROP TABLE IF EXISTS accounts_new")
            conn.execute("DROP TABLE IF EXISTS accounts_v1_rollback")
            conn.execute(
                """
                CREATE TABLE accounts_v1_rollback (
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    email TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active', 'suspended', 'closed')),
                    balance_cents INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    UNIQUE(tenant_id, email)
                )
                """
            )
            conn.execute(
                """
                INSERT INTO accounts_v1_rollback (
                    id, tenant_id, email, status, balance_cents, created_at
                )
                SELECT id, tenant_id, email, status, balance_cents, created_at
                FROM accounts
                """
            )

            copied_count = int(
                conn.execute("SELECT COUNT(*) FROM accounts_v1_rollback").fetchone()[0]
            )
            if copied_count != expected_count:
                raise MigrationError(
                    f"Rollback row conservation failed: expected {expected_count}, copied {copied_count}"
                )

            conn.execute("DROP TABLE accounts")
            conn.execute("ALTER TABLE accounts_v1_rollback RENAME TO accounts")

            conn.execute("DROP INDEX IF EXISTS idx_accounts_tenant_norm_email")
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_accounts_tenant_status
                    ON accounts(tenant_id, status)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_ledger_account_created
                    ON ledger_entries(account_id, created_at)
                """
            )

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise MigrationError(
                    f"Foreign key integrity violation after rollback: {fk_violations}"
                )

            conn.execute("DELETE FROM schema_migrations WHERE version >= 2")
            conn.execute(
                """
                INSERT OR IGNORE INTO schema_migrations (version, name, applied_at, checksum)
                VALUES (1, 'v1_initial_ledger', '2026-01-01T00:00:00Z', ?)
                """,
                (V1_CHECKSUM,),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.execute("PRAGMA foreign_keys = ON")

    rows_preserved = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
    return {"rolled_back": True, "version": 1, "rows_preserved": rows_preserved}
