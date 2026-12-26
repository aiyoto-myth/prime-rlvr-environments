"""Public smoke tests for `sql-migration-safety` (intentionally minimal)."""

from __future__ import annotations

import sqlite3
import unittest

from migration_kit import (
    backfill_v2_data,
    get_schema_version,
    init_v1_schema,
    migrate_v1_to_v2,
)


class SmokeMigrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        init_v1_schema(self.conn)
        self.conn.executemany(
            """
            INSERT INTO accounts (id, tenant_id, email, status, balance_cents, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (1, "acme", "alice@acme.test", "active", 500, "2026-01-02T00:00:00Z"),
                (2, "acme", "bob@acme.test", "active", 25_000, "2026-01-03T00:00:00Z"),
                (3, "beta", "carol@beta.test", "suspended", 150_000, "2026-01-04T00:00:00Z"),
            ],
        )
        self.conn.execute(
            """
            INSERT INTO ledger_entries (id, account_id, amount_cents, currency, memo, created_at)
            VALUES (10, 1, 500, 'USD', 'seed', '2026-01-02T01:00:00Z')
            """
        )
        self.conn.commit()

    def tearDown(self) -> None:
        self.conn.close()

    def test_basic_migrate_and_single_batch_backfill(self) -> None:
        res = migrate_v1_to_v2(self.conn)
        self.assertEqual(res["version"], 2)
        self.assertEqual(res["rows_migrated"], 3)
        self.assertEqual(get_schema_version(self.conn), 2)

        bf = backfill_v2_data(self.conn, batch_size=10)
        self.assertEqual(bf["remaining_rows"], 0)
        rows = self.conn.execute(
            "SELECT id, normalized_email, tier, migrated_v2 FROM accounts ORDER BY id"
        ).fetchall()
        self.assertEqual(
            rows,
            [
                (1, "alice@acme.test", "standard", 1),
                (2, "bob@acme.test", "pro", 1),
                (3, "carol@beta.test", "enterprise", 1),
            ],
        )


if __name__ == "__main__":
    unittest.main()
