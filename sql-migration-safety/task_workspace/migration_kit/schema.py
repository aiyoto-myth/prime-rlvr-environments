"""Schema definitions and version tracking for `migration_kit`."""

from __future__ import annotations

import hashlib
import sqlite3

V1_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    checksum TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    email TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'suspended', 'closed')),
    balance_cents INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, email)
);

CREATE TABLE IF NOT EXISTS ledger_entries (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    amount_cents INTEGER NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    memo TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accounts_tenant_status
    ON accounts(tenant_id, status);

CREATE INDEX IF NOT EXISTS idx_ledger_account_created
    ON ledger_entries(account_id, created_at);
"""

V1_CHECKSUM = hashlib.sha256(b"migration_kit:v1:initial_ledger").hexdigest()[:16]
V2_CHECKSUM = hashlib.sha256(b"migration_kit:v2:normalized_email_and_tier").hexdigest()[:16]


def init_v1_schema(conn: sqlite3.Connection) -> None:
    """Initialize a fresh database at schema version 1 with foreign keys enabled."""
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    with conn:
        conn.executescript(V1_SCHEMA_SQL)
        conn.execute(
            """
            INSERT OR IGNORE INTO schema_migrations (version, name, applied_at, checksum)
            VALUES (1, 'v1_initial_ledger', '2026-01-01T00:00:00Z', ?)
            """,
            (V1_CHECKSUM,),
        )
    conn.execute("PRAGMA foreign_keys = ON")


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied schema version, or 0 if uninitialized."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
    ).fetchone()
    if row is None:
        return 0
    ver = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    return int(ver[0]) if ver else 0


def get_table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    """Return ordered column names for a SQLite table."""
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return [str(r[1]) for r in rows]
