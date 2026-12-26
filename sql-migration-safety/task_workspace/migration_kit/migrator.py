"""Online shadow-table SQLite schema migration and rollback (BUGGY)."""

from __future__ import annotations

import sqlite3
from typing import Any

from .schema import V2_CHECKSUM, get_schema_version, get_table_columns


class MigrationError(RuntimeError):
    """Base error for schema migration failures."""


class MigrationConflictError(MigrationError):
    """Raised when pre-flight data invariants block a safe migration."""


def ensure_v2_indexes(conn: sqlite3.Connection) -> None:
    """Create indexes expected on schema v2.

    NOTE: Contains index uniqueness and secondary-index regression bugs!
    """
    # BUG 3b: Missing UNIQUE keyword on normalized_email index, and forgets
    # to recreate `idx_accounts_tenant_status`!
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_accounts_tenant_norm_email
            ON accounts(tenant_id, normalized_email)
        """
    )
    conn.commit()


def migrate_v1_to_v2(conn: sqlite3.Connection) -> dict[str, Any]:
    """Migrate database schema from v1 to v2 using a shadow-table rebuild.

    NOTE: Contains constraint loss, silent collision drop, FK disable leak,
    and index regression bugs!
    """
    if get_schema_version(conn) >= 2 and "normalized_email" in get_table_columns(conn, "accounts"):
        count = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
        return {"migrated": False, "version": 2, "rows_migrated": count}

    # BUG 1a: Turns foreign_keys OFF and never restores it to ON (and never runs foreign_key_check).
    conn.execute("PRAGMA foreign_keys = OFF")

    # BUG 1b: Shadow table drops CHECK constraint on `status` and `tier`!
    conn.execute("DROP TABLE IF EXISTS accounts_new")
    conn.execute(
        """
        CREATE TABLE accounts_new (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            email TEXT NOT NULL,
            status TEXT NOT NULL,
            balance_cents INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            normalized_email TEXT NOT NULL,
            tier TEXT NOT NULL DEFAULT 'standard',
            migrated_v2 INTEGER NOT NULL DEFAULT 0,
            UNIQUE(tenant_id, normalized_email)
        )
        """
    )

    # BUG 3a: Uses INSERT OR IGNORE instead of pre-flight collision detection,
    # silently destroying colliding rows instead of raising MigrationConflictError!
    conn.execute(
        """
        INSERT OR IGNORE INTO accounts_new (
            id, tenant_id, email, status, balance_cents, created_at,
            normalized_email, tier, migrated_v2
        )
        SELECT
            id, tenant_id, email, status, balance_cents, created_at,
            lower(trim(email)), 'standard', 0
        FROM accounts
        """
    )

    conn.execute("DROP TABLE accounts")
    conn.execute("ALTER TABLE accounts_new RENAME TO accounts")

    ensure_v2_indexes(conn)

    conn.execute(
        """
        INSERT OR REPLACE INTO schema_migrations (version, name, applied_at, checksum)
        VALUES (2, 'v2_normalized_email_and_tier', '2026-02-01T00:00:00Z', ?)
        """,
        (V2_CHECKSUM,),
    )
    conn.commit()

    rows_migrated = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
    return {"migrated": True, "version": 2, "rows_migrated": rows_migrated}


def rollback_v2_to_v1(conn: sqlite3.Connection) -> dict[str, Any]:
    """Revert schema from v2 back to v1.

    NOTE: Contains non-idempotency, constraint loss, and stale migration-table bugs!
    """
    # BUG 4: Fails if already v1 (no idempotency guard), drops CHECK/UNIQUE/indexes,
    # leaves PRAGMA foreign_keys OFF, and forgets to delete version 2 from schema_migrations!
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute(
        """
        CREATE TABLE accounts_v1_rollback (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            email TEXT NOT NULL,
            status TEXT NOT NULL,
            balance_cents INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO accounts_v1_rollback (id, tenant_id, email, status, balance_cents, created_at)
        SELECT id, tenant_id, email, status, balance_cents, created_at
        FROM accounts
        """
    )
    conn.execute("DROP TABLE accounts")
    conn.execute("ALTER TABLE accounts_v1_rollback RENAME TO accounts")
    conn.commit()

    rows_preserved = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
    return {"rolled_back": True, "version": 1, "rows_preserved": rows_preserved}
