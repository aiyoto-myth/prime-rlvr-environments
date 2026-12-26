"""Batched data backfill for v2 normalized emails and account tiers (REFERENCE)."""

from __future__ import annotations

import sqlite3
from typing import Any


class BackfillInterruptedError(RuntimeError):
    """Raised when a simulated crash interrupts a batched backfill."""


def compute_tier(balance_cents: int) -> str:
    """Map account balance in cents to its v2 billing tier."""
    if balance_cents >= 100_000:
        return "enterprise"
    if balance_cents >= 10_000:
        return "pro"
    return "standard"


def backfill_v2_data(
    conn: sqlite3.Connection,
    batch_size: int = 50,
    fail_after_batches: int | None = None,
) -> dict[str, Any]:
    """Atomically and resumably backfill `normalized_email`, `tier`, and `migrated_v2`.

    Uses keyset cursor pagination over `id` (`id > last_id`) and atomic per-batch
    transactions so rows are never skipped and simulated crashes leave zero partial updates.
    """
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")
    if fail_after_batches is not None and fail_after_batches < 0:
        raise ValueError("fail_after_batches must be non-negative")

    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA foreign_keys = ON")

    batches_completed = 0
    rows_updated = 0
    last_id = 0

    while True:
        rows = conn.execute(
            """
            SELECT id, email, balance_cents
            FROM accounts
            WHERE migrated_v2 = 0 AND id > ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (last_id, batch_size),
        ).fetchall()

        if not rows:
            break

        if fail_after_batches is not None and batches_completed >= fail_after_batches:
            raise BackfillInterruptedError(
                f"Simulated crash before batch {batches_completed + 1}"
            )

        updates = [
            (str(email).strip().lower(), compute_tier(int(balance_cents)), int(acct_id))
            for acct_id, email, balance_cents in rows
        ]

        with conn:
            conn.executemany(
                """
                UPDATE accounts
                SET normalized_email = ?, tier = ?, migrated_v2 = 1
                WHERE id = ? AND migrated_v2 = 0
                """,
                updates,
            )

        batches_completed += 1
        rows_updated += len(updates)
        last_id = int(rows[-1][0])

    remaining = int(
        conn.execute("SELECT COUNT(*) FROM accounts WHERE migrated_v2 = 0").fetchone()[0]
    )
    return {
        "batches_completed": int(batches_completed),
        "rows_updated": int(rows_updated),
        "remaining_rows": remaining,
    }
