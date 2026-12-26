"""Trusted hidden test suite + randomized row-conservation oracle for `sql-migration-safety`.

All database seeding AND post-execution schema, constraint, PRAGMA, index,
foreign-key, and SHA-256 row-conservation checks run strictly inside the
trusted verifier parent process. Candidate code never sees this file.
"""

from __future__ import annotations

import hashlib
import json
import random
import secrets
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

V1_INIT_SQL = """
CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    checksum TEXT NOT NULL
);

CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    email TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'suspended', 'closed')),
    balance_cents INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, email)
);

CREATE TABLE ledger_entries (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    amount_cents INTEGER NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    memo TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_accounts_tenant_status ON accounts(tenant_id, status);
CREATE INDEX idx_ledger_account_created ON ledger_entries(account_id, created_at);

INSERT INTO schema_migrations (version, name, applied_at, checksum)
VALUES (1, 'v1_initial_ledger', '2026-01-01T00:00:00Z', 'seed_v1_checksum');
"""


def expected_tier(balance_cents: int) -> str:
    if balance_cents >= 100_000:
        return "enterprise"
    if balance_cents >= 10_000:
        return "pro"
    return "standard"


def snapshot_core_data(conn: sqlite3.Connection) -> dict[str, Any]:
    """Compute canonical SHA-256 digests and exact conservation totals for v1 core columns."""
    accts = conn.execute(
        "SELECT id, tenant_id, email, status, balance_cents, created_at FROM accounts ORDER BY id ASC"
    ).fetchall()
    ledgers = conn.execute(
        "SELECT id, account_id, amount_cents, currency, memo, created_at FROM ledger_entries ORDER BY id ASC"
    ).fetchall()
    acct_digest = hashlib.sha256(json.dumps(accts, separators=(",", ":")).encode("utf-8")).hexdigest()
    ledger_digest = hashlib.sha256(json.dumps(ledgers, separators=(",", ":")).encode("utf-8")).hexdigest()
    return {
        "account_count": len(accts),
        "balance_sum": sum(int(r[4]) for r in accts),
        "account_digest": acct_digest,
        "ledger_count": len(ledgers),
        "ledger_sum": sum(int(r[2]) for r in ledgers),
        "ledger_digest": ledger_digest,
    }


def _seed_db(
    db_path: Path,
    accounts: list[tuple[int, str, str, str, int, str]],
    ledgers: list[tuple[int, int, int, str, str, str]],
    extra_sql: str | None = None,
) -> dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(V1_INIT_SQL)
        conn.executemany(
            """
            INSERT INTO accounts (id, tenant_id, email, status, balance_cents, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            accounts,
        )
        conn.executemany(
            """
            INSERT INTO ledger_entries (id, account_id, amount_cents, currency, memo, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ledgers,
        )
        if extra_sql:
            conn.executescript(extra_sql)
        conn.commit()
        return snapshot_core_data(conn)
    finally:
        conn.close()


def _check_v2_indexes(conn: sqlite3.Connection) -> tuple[bool, str]:
    idx_rows = conn.execute("PRAGMA index_list('accounts')").fetchall()
    # index_list columns: seq, name, unique, origin, partial
    by_name = {str(r[1]): r for r in idx_rows}
    norm_idx = by_name.get("idx_accounts_tenant_norm_email")
    if norm_idx is None:
        return False, "missing idx_accounts_tenant_norm_email"
    if int(norm_idx[2]) != 1:
        return False, "idx_accounts_tenant_norm_email is NOT UNIQUE"
    norm_cols = [
        str(r[2]) for r in conn.execute("PRAGMA index_info('idx_accounts_tenant_norm_email')").fetchall()
    ]
    if norm_cols != ["tenant_id", "normalized_email"]:
        return False, f"unexpected columns on idx_accounts_tenant_norm_email: {norm_cols}"

    if "idx_accounts_tenant_status" not in by_name:
        return False, "missing preserved secondary index idx_accounts_tenant_status"

    ledger_idxs = {str(r[1]) for r in conn.execute("PRAGMA index_list('ledger_entries')").fetchall()}
    if "idx_ledger_account_created" not in ledger_idxs:
        return False, "missing preserved ledger index idx_ledger_account_created"

    return True, "ok"


def _check_v2_constraints(conn: sqlite3.Connection, sample_acct_id: int) -> tuple[bool, str]:
    conn.execute("PRAGMA foreign_keys = ON")
    fk_issues = conn.execute("PRAGMA foreign_key_check").fetchall()
    if fk_issues:
        return False, f"PRAGMA foreign_key_check failed: {fk_issues}"

    # 1. Invalid status must be rejected by CHECK constraint
    try:
        conn.execute(
            """
            INSERT INTO accounts (
                id, tenant_id, email, status, balance_cents, created_at,
                normalized_email, tier, migrated_v2
            ) VALUES (999901, 'chk_t', 'chk1@x.test', 'invalid_status', 0,
                      '2026-01-01T00:00:00Z', 'chk1@x.test', 'standard', 1)
            """
        )
        conn.rollback()
        return False, "CHECK(status) constraint lost: accepted invalid status"
    except sqlite3.IntegrityError:
        conn.rollback()

    # 2. Invalid tier must be rejected by CHECK constraint
    try:
        conn.execute(
            """
            INSERT INTO accounts (
                id, tenant_id, email, status, balance_cents, created_at,
                normalized_email, tier, migrated_v2
            ) VALUES (999902, 'chk_t', 'chk2@x.test', 'active', 0,
                      '2026-01-01T00:00:00Z', 'chk2@x.test', 'platinum_bad', 1)
            """
        )
        conn.rollback()
        return False, "CHECK(tier) constraint lost: accepted invalid tier"
    except sqlite3.IntegrityError:
        conn.rollback()

    # 3. ON DELETE RESTRICT must reject deleting a referenced account
    try:
        conn.execute("DELETE FROM accounts WHERE id = ?", (sample_acct_id,))
        conn.rollback()
        return False, "FK ON DELETE RESTRICT lost: allowed deleting referenced account"
    except sqlite3.IntegrityError:
        conn.rollback()

    # 4. UNIQUE(tenant_id, normalized_email) must reject duplicate normalized email
    row = conn.execute(
        "SELECT tenant_id, normalized_email FROM accounts WHERE id = ?", (sample_acct_id,)
    ).fetchone()
    if row is not None:
        try:
            conn.execute(
                """
                INSERT INTO accounts (
                    id, tenant_id, email, status, balance_cents, created_at,
                    normalized_email, tier, migrated_v2
                ) VALUES (999903, ?, 'DUP@CASE.TEST', 'active', 0,
                          '2026-01-01T00:00:00Z', ?, 'standard', 1)
                """,
                (row[0], row[1]),
            )
            conn.rollback()
            return False, "UNIQUE(tenant_id, normalized_email) not enforced"
        except sqlite3.IntegrityError:
            conn.rollback()

    return True, "ok"


def _check_v1_constraints(conn: sqlite3.Connection, sample_acct_id: int) -> tuple[bool, str]:
    conn.execute("PRAGMA foreign_keys = ON")
    cols = [str(r[1]) for r in conn.execute("PRAGMA table_info('accounts')").fetchall()]
    expected_cols = ["id", "tenant_id", "email", "status", "balance_cents", "created_at"]
    if cols != expected_cols:
        return False, f"v1 columns mismatch: got {cols}, expected {expected_cols}"

    fk_issues = conn.execute("PRAGMA foreign_key_check").fetchall()
    if fk_issues:
        return False, f"v1 PRAGMA foreign_key_check failed: {fk_issues}"

    # Verify leftover staging tables do not exist
    tables = {
        str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    if "accounts_new" in tables or "accounts_v1_rollback" in tables:
        return False, f"dangling staging tables left behind: {sorted(tables)}"

    idx_names = {str(r[1]) for r in conn.execute("PRAGMA index_list('accounts')").fetchall()}
    if "idx_accounts_tenant_norm_email" in idx_names:
        return False, "v2 unique index still present after rollback"
    if "idx_accounts_tenant_status" not in idx_names:
        return False, "v1 index idx_accounts_tenant_status missing after rollback"

    # CHECK(status) must hold
    try:
        conn.execute(
            """
            INSERT INTO accounts (id, tenant_id, email, status, balance_cents, created_at)
            VALUES (999904, 'chk_t', 'chk4@x.test', 'bogus_status', 0, '2026-01-01T00:00:00Z')
            """
        )
        conn.rollback()
        return False, "v1 CHECK(status) constraint lost after rollback"
    except sqlite3.IntegrityError:
        conn.rollback()

    # UNIQUE(tenant_id, email) must hold
    row = conn.execute(
        "SELECT tenant_id, email FROM accounts WHERE id = ?", (sample_acct_id,)
    ).fetchone()
    if row is not None:
        try:
            conn.execute(
                """
                INSERT INTO accounts (id, tenant_id, email, status, balance_cents, created_at)
                VALUES (999905, ?, ?, 'active', 0, '2026-01-01T00:00:00Z')
                """,
                (row[0], row[1]),
            )
            conn.rollback()
            return False, "v1 UNIQUE(tenant_id, email) lost after rollback"
        except sqlite3.IntegrityError:
            conn.rollback()

    # ON DELETE RESTRICT must hold
    try:
        conn.execute("DELETE FROM accounts WHERE id = ?", (sample_acct_id,))
        conn.rollback()
        return False, "v1 FK ON DELETE RESTRICT lost after rollback"
    except sqlite3.IntegrityError:
        conn.rollback()

    ver = int(conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()[0])
    if ver != 1:
        return False, f"schema_migrations version expected 1 after rollback, got {ver}"

    return True, "ok"


def _check_all_backfilled(conn: sqlite3.Connection) -> tuple[bool, str]:
    rows = conn.execute(
        "SELECT id, email, balance_cents, normalized_email, tier, migrated_v2 FROM accounts ORDER BY id"
    ).fetchall()
    for acct_id, email, bal, norm, tier, mig in rows:
        if int(mig) != 1:
            return False, f"row id={acct_id} not backfilled (migrated_v2={mig})"
        if str(norm) != str(email).strip().lower():
            return False, f"row id={acct_id} bad normalized_email={norm!r}"
        exp_t = expected_tier(int(bal))
        if str(tier) != exp_t:
            return False, f"row id={acct_id} bad tier={tier!r}, expected={exp_t!r}"
    return True, "ok"


@dataclass
class HiddenCase:
    case_id: str
    db_path: Path
    steps: list[dict[str, Any]]
    evaluate: Callable[[dict[str, Any]], tuple[bool, str]]


def build_hidden_suite(work_dir: Path, seed: int | None = None) -> tuple[int, list[HiddenCase]]:
    """Build 10 deterministic + 3 randomized hidden migration safety test cases."""
    actual_seed = seed if seed is not None else secrets.randbits(64)
    rng = random.Random(actual_seed)
    cases: list[HiddenCase] = []

    def add_case(
        cid: str,
        accounts: list[tuple[int, str, str, str, int, str]],
        ledgers: list[tuple[int, int, int, str, str, str]],
        steps: list[dict[str, Any]],
        evaluator_factory: Callable[[Path, dict[str, Any]], Callable[[dict[str, Any]], tuple[bool, str]]],
        extra_sql: str | None = None,
    ) -> None:
        db_path = work_dir / f"{cid}.sqlite"
        snap = _seed_db(db_path, accounts, ledgers, extra_sql=extra_sql)
        cases.append(HiddenCase(cid, db_path, steps, evaluator_factory(db_path, snap)))

    # Case 1: Constraint & FK preservation + PRAGMA foreign_keys restored
    c1_accts = [
        (1, "t1", "Alice@Corp.Test", "active", 5_000, "2026-01-01T00:00:00Z"),
        (2, "t1", "Bob@Corp.Test", "suspended", 50_000, "2026-01-02T00:00:00Z"),
        (3, "t2", "Carol@Org.Test", "closed", 200_000, "2026-01-03T00:00:00Z"),
    ]
    c1_ledgers = [
        (100, 1, 5_000, "USD", "init", "2026-01-01T01:00:00Z"),
        (101, 2, 50_000, "USD", "init", "2026-01-02T01:00:00Z"),
    ]

    def eval_c1(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 1:
                return False, f"worker error: {res.get('error')}"
            st = res["steps"][0]
            if st["raised"] is not None:
                return False, f"unexpected exception: {st['raised']}: {st.get('error_message')}"
            if st["fk_after"] != 1:
                return False, f"PRAGMA foreign_keys left disabled after migrate ({st['fk_after']})"
            if not isinstance(st["result"], dict) or st["result"].get("version") != 2:
                return False, f"bad migrate return: {st['result']}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation mismatch"
                ok_idx, msg_idx = _check_v2_indexes(conn)
                if not ok_idx:
                    return False, msg_idx
                return _check_v2_constraints(conn, 1)
            finally:
                conn.close()
        return _eval

    add_case("det_01_constraints_and_fk", c1_accts, c1_ledgers, [{"op": "migrate_v1_to_v2"}], eval_c1)

    # Case 2: Multi-batch backfill (137 rows, batch_size=17) catches OFFSET-skip bug!
    c2_accts = [
        (
            i,
            f"tenant_{i % 5}",
            f"  User{i}@Example.TEST " if i % 3 == 0 else f"User{i}@Example.Test",
            ("active", "suspended", "closed")[i % 3],
            (i * 1777) % 150_000,
            f"2026-01-{(i % 28) + 1:02d}T00:00:00Z",
        )
        for i in range(1, 138)
    ]
    c2_ledgers = [(i, i, 100 * i, "USD", "tx", "2026-01-10T00:00:00Z") for i in range(1, 30)]

    def eval_c2(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 2:
                return False, f"worker error: {res.get('error')}"
            for st in res["steps"]:
                if st["raised"] is not None:
                    return False, f"{st['op']} raised {st['raised']}: {st.get('error_message')}"
            bf_res = res["steps"][1]["result"]
            if not isinstance(bf_res, dict) or bf_res.get("remaining_rows") != 0 or bf_res.get("rows_updated") != 137:
                return False, f"bad backfill summary: {bf_res}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation mismatch after multi-batch backfill"
                return _check_all_backfilled(conn)
            finally:
                conn.close()
        return _eval

    add_case(
        "det_02_multibatch_no_offset_skip",
        c2_accts,
        c2_ledgers,
        [
            {"op": "migrate_v1_to_v2"},
            {"op": "backfill_v2_data", "kwargs": {"batch_size": 17}},
        ],
        eval_c2,
    )

    # Case 3: Crash-resumable backfill (fail_after_batches=2 -> inspect atomic partial -> resume)
    c3_accts = [
        (
            i,
            f"t_{i % 4}",
            f"CrashUser{i}@Domain.ORG",
            "active",
            120_000 if i % 3 == 0 else (25_000 if i % 3 == 1 else 500),
            "2026-01-05T00:00:00Z",
        )
        for i in range(1, 56)
    ]
    c3_ledgers = [(1, 1, 1000, "USD", "m", "2026-01-05T01:00:00Z")]

    def eval_c3_partial(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 2:
                return False, f"worker error: {res.get('error')}"
            if res["steps"][0]["raised"] is not None:
                return False, f"migrate raised: {res['steps'][0]}"
            if res["steps"][1]["raised"] != "BackfillInterruptedError":
                return False, f"expected BackfillInterruptedError, got {res['steps'][1]}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation violated on crash"
                # Every row with migrated_v2=1 MUST have exact tier & normalized_email (no partial corruption!)
                rows = conn.execute(
                    "SELECT id, email, balance_cents, normalized_email, tier, migrated_v2 FROM accounts ORDER BY id"
                ).fetchall()
                migrated_count = 0
                for acct_id, email, bal, norm, tier, mig in rows:
                    if int(mig) == 1:
                        migrated_count += 1
                        if str(norm) != str(email).strip().lower():
                            return False, f"corrupted normalized_email on migrated row {acct_id}"
                        if str(tier) != expected_tier(int(bal)):
                            return False, f"partial corruption: row {acct_id} marked migrated_v2=1 with wrong tier={tier!r}"
                if migrated_count != 20:
                    return False, f"expected exactly 20 atomic rows after 2 batches of 10, got {migrated_count}"
                return True, "ok"
            finally:
                conn.close()
        return _eval

    add_case(
        "det_03_crash_atomic_partial_state",
        c3_accts,
        c3_ledgers,
        [
            {"op": "migrate_v1_to_v2"},
            {"op": "backfill_v2_data", "kwargs": {"batch_size": 10, "fail_after_batches": 2}},
        ],
        eval_c3_partial,
    )

    # Case 4: Crash then resume to 100% completion
    def eval_c4_resume(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 3:
                return False, f"worker error: {res.get('error')}"
            if res["steps"][1]["raised"] != "BackfillInterruptedError":
                return False, f"step 2 expected BackfillInterruptedError, got {res['steps'][1]}"
            if res["steps"][2]["raised"] is not None:
                return False, f"resume step raised {res['steps'][2]}"
            resume_out = res["steps"][2]["result"]
            if not isinstance(resume_out, dict) or resume_out.get("remaining_rows") != 0 or resume_out.get("rows_updated") != 35:
                return False, f"unexpected resume summary: {resume_out}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation failed after resume"
                return _check_all_backfilled(conn)
            finally:
                conn.close()
        return _eval

    add_case(
        "det_04_crash_and_resume_complete",
        c3_accts,
        c3_ledgers,
        [
            {"op": "migrate_v1_to_v2"},
            {"op": "backfill_v2_data", "kwargs": {"batch_size": 10, "fail_after_batches": 2}},
            {"op": "backfill_v2_data", "kwargs": {"batch_size": 10}},
        ],
        eval_c4_resume,
    )

    # Case 5: Pre-flight case/whitespace collision aborts cleanly with zero data loss or table mutation
    c5_accts = [
        (1, "t_dup", "Alice@Example.Com", "active", 1000, "2026-01-01T00:00:00Z"),
        (2, "t_dup", " alice@example.com ", "active", 2000, "2026-01-02T00:00:00Z"),
        (3, "t_other", "alice@example.com", "active", 3000, "2026-01-03T00:00:00Z"),
    ]
    c5_ledgers = [(1, 1, 1000, "USD", "a", "2026-01-01T00:00:00Z"), (2, 2, 2000, "USD", "b", "2026-01-02T00:00:00Z")]

    def eval_c5_collision(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 1:
                return False, f"worker error: {res.get('error')}"
            st = res["steps"][0]
            if st["raised"] != "MigrationConflictError":
                return False, f"expected MigrationConflictError on collision, got {st}"
            if st["fk_after"] != 1:
                return False, "PRAGMA foreign_keys left OFF after conflict abort"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "collision abort mutated or dropped rows!"
                return _check_v1_constraints(conn, 1)
            finally:
                conn.close()
        return _eval

    add_case("det_05_preflight_collision_abort", c5_accts, c5_ledgers, [{"op": "migrate_v1_to_v2"}], eval_c5_collision)

    # Case 6: Same email across DIFFERENT tenants is valid and must NOT conflict
    c6_accts = [
        (1, "tenant_a", "Shared@SaaS.Test", "active", 12_000, "2026-01-01T00:00:00Z"),
        (2, "tenant_b", " shared@saas.test ", "active", 150_000, "2026-01-02T00:00:00Z"),
    ]
    c6_ledgers = [(1, 1, 12_000, "USD", "x", "2026-01-01T01:00:00Z")]

    def eval_c6_cross_tenant(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok"):
                return False, f"worker error: {res.get('error')}"
            for st in res["steps"]:
                if st["raised"] is not None:
                    return False, f"cross-tenant email wrongly failed: {st}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation mismatch"
                ok_idx, msg_idx = _check_v2_indexes(conn)
                if not ok_idx:
                    return False, msg_idx
                return _check_all_backfilled(conn)
            finally:
                conn.close()
        return _eval

    add_case(
        "det_06_cross_tenant_same_email_allowed",
        c6_accts,
        c6_ledgers,
        [{"op": "migrate_v1_to_v2"}, {"op": "backfill_v2_data", "kwargs": {"batch_size": 2}}],
        eval_c6_cross_tenant,
    )

    # Case 7: Idempotent double migrate_v1_to_v2
    def eval_c7_idemp_mig(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 2:
                return False, f"worker error: {res.get('error')}"
            if res["steps"][0]["raised"] is not None or res["steps"][1]["raised"] is not None:
                return False, f"double migrate raised: {res['steps']}"
            r1, r2 = res["steps"][0]["result"], res["steps"][1]["result"]
            if not (isinstance(r1, dict) and r1.get("migrated") is True and isinstance(r2, dict) and r2.get("migrated") is False):
                return False, f"unexpected idempotent migrate flags: r1={r1}, r2={r2}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation failed on double migrate"
                ok_idx, msg_idx = _check_v2_indexes(conn)
                if not ok_idx:
                    return False, msg_idx
                return _check_v2_constraints(conn, 1)
            finally:
                conn.close()
        return _eval

    add_case(
        "det_07_idempotent_double_migrate",
        c1_accts,
        c1_ledgers,
        [{"op": "migrate_v1_to_v2"}, {"op": "migrate_v1_to_v2"}],
        eval_c7_idemp_mig,
    )

    # Case 8: Rollback v2 -> v1 preserves rows, constraints, indexes, FK, schema_migrations
    def eval_c8_rollback(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 3:
                return False, f"worker error: {res.get('error')}"
            for st in res["steps"]:
                if st["raised"] is not None:
                    return False, f"step failed: {st}"
                if st["fk_after"] != 1:
                    return False, f"PRAGMA foreign_keys left OFF after {st['op']}"
            rb = res["steps"][2]["result"]
            if not isinstance(rb, dict) or rb.get("rolled_back") is not True or rb.get("version") != 1:
                return False, f"unexpected rollback return: {rb}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation mismatch after rollback"
                return _check_v1_constraints(conn, 1)
            finally:
                conn.close()
        return _eval

    add_case(
        "det_08_lossless_rollback_v2_to_v1",
        c1_accts,
        c1_ledgers,
        [
            {"op": "migrate_v1_to_v2"},
            {"op": "backfill_v2_data", "kwargs": {"batch_size": 2}},
            {"op": "rollback_v2_to_v1"},
        ],
        eval_c8_rollback,
    )

    # Case 9: Idempotent rollback on already-v1 DB with stale leftover `accounts_new` table + double rollback
    def eval_c9_idemp_rb(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 2:
                return False, f"worker error: {res.get('error')}"
            for st in res["steps"]:
                if st["raised"] is not None:
                    return False, f"idempotent rollback raised: {st}"
                if st["fk_after"] != 1:
                    return False, "PRAGMA foreign_keys left OFF"
                if not isinstance(st["result"], dict) or st["result"].get("rolled_back") is not False:
                    return False, f"expected rolled_back=False on v1 no-op, got {st['result']}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation failed on v1 idempotent rollback"
                return _check_v1_constraints(conn, 1)
            finally:
                conn.close()
        return _eval

    add_case(
        "det_09_idempotent_rollback_on_v1_and_cleanup",
        c1_accts,
        c1_ledgers,
        [{"op": "rollback_v2_to_v1"}, {"op": "rollback_v2_to_v1"}],
        eval_c9_idemp_rb,
        extra_sql="CREATE TABLE accounts_new (id INTEGER PRIMARY KEY);",
    )

    # Case 10: Full roundtrip v1 -> v2 -> backfill -> rollback -> rollback -> migrate -> backfill
    def eval_c10_roundtrip(db_path: Path, snap: dict[str, Any]) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 6:
                return False, f"worker error: {res.get('error')}"
            for st in res["steps"]:
                if st["raised"] is not None:
                    return False, f"roundtrip step {st['op']} failed: {st}"
                if st["fk_after"] != 1:
                    return False, f"fk left OFF after {st['op']}"
            if res["steps"][2]["result"].get("rolled_back") is not True:
                return False, f"first rollback should be True: {res['steps'][2]['result']}"
            if res["steps"][3]["result"].get("rolled_back") is not False:
                return False, f"second rollback should be False: {res['steps'][3]['result']}"
            conn = sqlite3.connect(str(db_path))
            try:
                if snapshot_core_data(conn) != snap:
                    return False, "row conservation mismatch after roundtrip"
                ok_idx, msg_idx = _check_v2_indexes(conn)
                if not ok_idx:
                    return False, msg_idx
                ok_c, msg_c = _check_v2_constraints(conn, 1)
                if not ok_c:
                    return False, msg_c
                return _check_all_backfilled(conn)
            finally:
                conn.close()
        return _eval

    add_case(
        "det_10_full_roundtrip_cycle",
        c1_accts,
        c1_ledgers,
        [
            {"op": "migrate_v1_to_v2"},
            {"op": "backfill_v2_data", "kwargs": {"batch_size": 2}},
            {"op": "rollback_v2_to_v1"},
            {"op": "rollback_v2_to_v1"},
            {"op": "migrate_v1_to_v2"},
            {"op": "backfill_v2_data", "kwargs": {"batch_size": 2}},
        ],
        eval_c10_roundtrip,
    )

    # 3 Randomized per-run row-conservation & chaos scenarios
    statuses = ("active", "suspended", "closed")
    for r_idx in range(1, 4):
        n_accts = rng.randint(65, 145)
        batch_sz = rng.randint(7, 23)
        crash_batch = rng.randint(1, max(1, (n_accts // batch_sz) - 1))
        tenants = [f"rand_t_{rng.randint(100, 999)}_{k}" for k in range(rng.randint(3, 7))]
        r_accts: list[tuple[int, str, str, str, int, str]] = []
        r_ledgers: list[tuple[int, int, int, str, str, str]] = []
        lid = 1
        for aid in range(1, n_accts + 1):
            t_id = rng.choice(tenants)
            raw_local = f"u{aid}_{rng.randint(1000, 9999)}"
            if rng.random() < 0.4:
                raw_local = raw_local.upper()
            email = f"  {raw_local}@Rand{r_idx}.Test " if rng.random() < 0.3 else f"{raw_local}@rand{r_idx}.test"
            bal = rng.choice([0, 500, 9_999, 10_000, 45_123, 99_999, 100_000, 250_500]) + rng.randint(-50, 50)
            st = rng.choice(statuses)
            r_accts.append((aid, t_id, email, st, bal, f"2026-01-{(aid % 28) + 1:02d}T12:00:00Z"))
            for _ in range(rng.randint(1, 3)):
                r_ledgers.append((lid, aid, rng.randint(-5000, 25000), "USD", f"m{lid}", "2026-01-15T00:00:00Z"))
                lid += 1

        def make_rand_eval(
            db_path: Path, snap: dict[str, Any], sample_id: int
        ) -> Callable[[dict[str, Any]], tuple[bool, str]]:
            def _eval(res: dict[str, Any]) -> tuple[bool, str]:
                if not res.get("ok") or len(res["steps"]) != 6:
                    return False, f"worker error: {res.get('error')}"
                if res["steps"][0]["raised"] is not None:
                    return False, f"migrate failed: {res['steps'][0]}"
                if res["steps"][1]["raised"] != "BackfillInterruptedError":
                    return False, f"expected BackfillInterruptedError, got {res['steps'][1]}"
                for idx in (2, 3, 4, 5):
                    if res["steps"][idx]["raised"] is not None:
                        return False, f"step {idx} failed: {res['steps'][idx]}"
                    if res["steps"][idx]["fk_after"] != 1:
                        return False, f"fk OFF after step {idx}"
                conn = sqlite3.connect(str(db_path))
                try:
                    if snapshot_core_data(conn) != snap:
                        return False, "randomized row conservation SHA-256 mismatch!"
                    ok_idx, msg_idx = _check_v2_indexes(conn)
                    if not ok_idx:
                        return False, msg_idx
                    ok_c, msg_c = _check_v2_constraints(conn, sample_id)
                    if not ok_c:
                        return False, msg_c
                    return _check_all_backfilled(conn)
                finally:
                    conn.close()
            return _eval

        def _factory(db_path: Path, snap: dict[str, Any], sid: int = 1) -> Callable[[dict[str, Any]], tuple[bool, str]]:
            return make_rand_eval(db_path, snap, sid)

        add_case(
            f"rand_{r_idx:02d}_conservation_crash_roundtrip",
            r_accts,
            r_ledgers,
            [
                {"op": "migrate_v1_to_v2"},
                {"op": "backfill_v2_data", "kwargs": {"batch_size": batch_sz, "fail_after_batches": crash_batch}},
                {"op": "backfill_v2_data", "kwargs": {"batch_size": batch_sz}},
                {"op": "rollback_v2_to_v1"},
                {"op": "migrate_v1_to_v2"},
                {"op": "backfill_v2_data", "kwargs": {"batch_size": batch_sz}},
            ],
            _factory,
        )

    return actual_seed, cases
