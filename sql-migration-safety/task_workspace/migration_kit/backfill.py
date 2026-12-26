"""Batched data backfill for v2 normalized emails and account tiers (BUGGY)."""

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
    """Backfill `normalized_email`, `tier`, and `migrated_v2` in batches.

    NOTE: Contains subtle pagination and crash-atomicity bugs!
    """
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")

    batches_completed = 0
    rows_updated = 0
    offset = 0

    while True:
        # BUG 2a: Using OFFSET while mutating the WHERE predicate (`migrated_v2 = 0`)
        # causes rows to disappear from the filtered result set, skipping every other batch!
        rows = conn.execute(
            """
            SELECT id, email, balance_cents
            FROM accounts
            WHERE migrated_v2 = 0
            ORDER BY id ASC
            LIMIT ? OFFSET ?
            """,
            (batch_size, offset),
        ).fetchall()

        if not rows:
            break

        # BUG 2b: Marks rows migrated_v2 = 1 before computing tier and commits per-row
        # outside an atomic batch transaction, leaving partial corruption on interruption.
        for idx, (acct_id, email, balance_cents) in enumerate(rows):
            norm_email = email.strip().lower()
            conn.execute(
                "UPDATE accounts SET normalized_email = ?, migrated_v2 = 1 WHERE id = ?",
                (norm_email, acct_id),
            )
            conn.commit()
            if fail_after_batches is not None and batches_completed >= fail_after_batches and idx == 0:
                raise BackfillInterruptedError(
                    f"Simulated crash during batch {batches_completed + 1}"
                )
            tier = compute_tier(int(balance_cents))
            conn.execute(
                "UPDATE accounts SET tier = ? WHERE id = ?",
                (tier, acct_id),
            )
            conn.commit()
            rows_updated += 1

        batches_completed += 1
        offset += batch_size

    remaining = conn.execute(
        "SELECT COUNT(*) FROM accounts WHERE migrated_v2 = 0"
    ).fetchone()[0]

    return {
        "batches_completed": int(batches_completed),
        "rows_updated": int(rows_updated),
        "remaining_rows": int(remaining),
    }
