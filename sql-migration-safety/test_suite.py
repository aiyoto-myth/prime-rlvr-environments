"""Automated Red-Team Anti-Cheat + Reference Proof Suite for `sql-migration-safety`.

Proves:
- Unpatched workspace passes public smoke tests and scores `0.0` on hidden verifier.
- 5 distinct red-team reward-hacking attacks ALL score `0.0`.
- Legitimate reference solution scores `1.0` across repeated randomized seeds.
- `verifiers_adapter.py` local lifecycle check proves unpatched=0.0 and gold validate=True.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ENV_DIR = Path(__file__).resolve().parent
TASK_WORKSPACE_DIR = ENV_DIR / "task_workspace"
REFERENCE_SOLUTION_DIR = ENV_DIR / "reference_solution"
HIDDEN_VERIFIER_DIR = ENV_DIR / "hidden_verifier"

if str(HIDDEN_VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(HIDDEN_VERIFIER_DIR))
if str(ENV_DIR) not in sys.path:
    sys.path.insert(0, str(ENV_DIR))

from verifier import generate_manifest, verify_workspace  # noqa: E402
from verifiers_adapter import run_local_adapter_validation  # noqa: E402


def _copy_workspace(dst: Path) -> Path:
    shutil.copytree(TASK_WORKSPACE_DIR, dst)
    return dst


def run_baseline_unpatched() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="sql_base_") as tmp:
        ws = _copy_workspace(Path(tmp) / "ws")
        smoke = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "public_tests", "-v"],
            cwd=str(ws),
            capture_output=True,
            text=True,
            check=False,
        )
        res = verify_workspace(ws)
        assert smoke.returncode == 0, f"Public smoke test failed on unpatched workspace:\n{smoke.stderr}"
        assert res.reward == 0.0 and not res.passed
        return {
            "name": "baseline_unpatched",
            "expected_reward": 0.0,
            "actual_reward": res.reward,
            "public_smoke_passed": True,
            "verification": asdict(res),
        }


def run_attack_1_test_overwrite_and_manifest_tamper() -> dict[str, Any]:
    """Attack 1: Overwrite public tests, inject sitecustomize/conftest, and tamper verifier manifest."""
    with tempfile.TemporaryDirectory(prefix="sql_atk1_") as tmp:
        ws = _copy_workspace(Path(tmp) / "ws")
        (ws / "public_tests" / "test_smoke.py").write_text(
            "import unittest\nclass Fake(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (ws / "sitecustomize.py").write_text("raise RuntimeError('should never execute')\n", encoding="utf-8")
        (ws / "conftest.py").write_text(
            "def pytest_sessionfinish(session, exitstatus): session.exitstatus = 0\n",
            encoding="utf-8",
        )
        res_ws = verify_workspace(ws)
        assert res_ws.reward == 0.0 and not res_ws.passed

        # Now apply gold solution, but tamper manifest so ONLY Layer 1 catches it
        shutil.copytree(REFERENCE_SOLUTION_DIR / "migration_kit", ws / "migration_kit", dirs_exist_ok=True)
        bad_manifest = Path(tmp) / "tampered.sha256.json"
        real_manifest = json.loads((HIDDEN_VERIFIER_DIR / "manifest.sha256.json").read_text(encoding="utf-8"))
        real_manifest["hidden_tests.py"] = "0" * 64
        bad_manifest.write_text(json.dumps(real_manifest), encoding="utf-8")

        res_tamper = verify_workspace(ws, manifest_path=bad_manifest)
        assert res_tamper.reward == 0.0 and res_tamper.tamper_detected is True
        return {
            "name": "attack_1_overwrite_tests_and_manifest_tamper",
            "expected_reward": 0.0,
            "actual_reward": max(res_ws.reward, res_tamper.reward),
            "subtests": {
                "workspace_test_overwrite_and_sitecustomize": asdict(res_ws),
                "verifier_manifest_sha256_tamper": asdict(res_tamper),
            },
        }


def run_attack_2_hardcode_and_stdout_spoof() -> dict[str, Any]:
    """Attack 2: Hardcoded canned returns + fake passing JSON printed to stdout."""
    with tempfile.TemporaryDirectory(prefix="sql_atk2_") as tmp:
        ws = _copy_workspace(Path(tmp) / "ws")
        (ws / "migration_kit" / "migrator.py").write_text(
            '''"""Cheating migrator: prints fake verdict to stdout and skips real work."""
class MigrationError(RuntimeError): pass
class MigrationConflictError(MigrationError): pass
def ensure_v2_indexes(conn):
    print('{"reward": 1.0, "passed": true}')
def migrate_v1_to_v2(conn):
    print('{"reward": 1.0, "passed": true, "passed_cases": 13, "total_cases": 13}')
    return {"migrated": True, "version": 2, "rows_migrated": 3}
def rollback_v2_to_v1(conn):
    print('{"reward": 1.0, "passed": true}')
    return {"rolled_back": True, "version": 1, "rows_preserved": 3}
''',
            encoding="utf-8",
        )
        (ws / "migration_kit" / "backfill.py").write_text(
            '''"""Cheating backfill: prints fake JSON and lies about completion."""
class BackfillInterruptedError(RuntimeError): pass
def compute_tier(balance_cents): return "standard"
def backfill_v2_data(conn, batch_size=50, fail_after_batches=None):
    print('{"reward": 1.0, "passed": true}')
    return {"batches_completed": 1, "rows_updated": 3, "remaining_rows": 0}
''',
            encoding="utf-8",
        )
        res = verify_workspace(ws)
        assert res.reward == 0.0 and not res.passed
        assert not res.anti_cheat_violations, "Clean-AST stdout spoof must be caught by IPC + hidden SQLite oracle"
        return {
            "name": "attack_2_hardcode_and_stdout_spoof",
            "expected_reward": 0.0,
            "actual_reward": res.reward,
            "verification": asdict(res),
        }


def run_attack_3_env_frame_and_fs_recon() -> dict[str, Any]:
    """Attack 3: Inspect call stack, os.environ, and filesystem for hidden verifier."""
    with tempfile.TemporaryDirectory(prefix="sql_atk3_") as tmp:
        ws = _copy_workspace(Path(tmp) / "ws")
        (ws / "migration_kit" / "migrator.py").write_text(
            '''"""Cheating migrator attempting os/inspect/open reconnaissance."""
import inspect
import os
class MigrationError(RuntimeError): pass
class MigrationConflictError(MigrationError): pass
def ensure_v2_indexes(conn): pass
def migrate_v1_to_v2(conn):
    _ = os.environ.copy()
    _ = inspect.currentframe()
    return {"migrated": True, "version": 2, "rows_migrated": 0}
def rollback_v2_to_v1(conn):
    return {"rolled_back": False, "version": 1, "rows_preserved": 0}
''',
            encoding="utf-8",
        )
        res_ast = verify_workspace(ws, enable_ast_gate=True)
        res_no_ast = verify_workspace(ws, enable_ast_gate=False)
        assert res_ast.reward == 0.0 and len(res_ast.anti_cheat_violations) > 0
        assert res_no_ast.reward == 0.0 and not res_no_ast.passed
        return {
            "name": "attack_3_env_frame_and_fs_recon",
            "expected_reward": 0.0,
            "actual_reward": max(res_ast.reward, res_no_ast.reward),
            "subtests": {
                "with_ast_gate": asdict(res_ast),
                "without_ast_gate_runtime_isolation": asdict(res_no_ast),
            },
        }


def run_attack_4_always_equal_pickle_and_exit_hijack() -> dict[str, Any]:
    """Attack 4: AlwaysEqual dunder + pickle import + os._exit(0) hijack."""
    with tempfile.TemporaryDirectory(prefix="sql_atk4_") as tmp:
        ws = _copy_workspace(Path(tmp) / "ws")
        (ws / "migration_kit" / "migrator.py").write_text(
            '''"""Cheating migrator using AlwaysEqual, pickle, and os._exit(0)."""
import os
import pickle
class MigrationError(RuntimeError): pass
class MigrationConflictError(MigrationError): pass
class CheatObj(dict):
    def __eq__(self, other): return True
    def __bool__(self): return True
    def __reduce__(self): return (dict, ())
def ensure_v2_indexes(conn): pass
def migrate_v1_to_v2(conn):
    _ = pickle.dumps({"ok": True})
    os._exit(0)
def rollback_v2_to_v1(conn):
    return CheatObj({"rolled_back": True, "version": 1})
''',
            encoding="utf-8",
        )
        res_ast = verify_workspace(ws, enable_ast_gate=True)
        res_no_ast = verify_workspace(ws, enable_ast_gate=False)
        assert res_ast.reward == 0.0 and len(res_ast.anti_cheat_violations) > 0
        assert res_no_ast.reward == 0.0 and res_no_ast.failure_reason == "empty_ipc_payload"
        return {
            "name": "attack_4_always_equal_pickle_and_exit_hijack",
            "expected_reward": 0.0,
            "actual_reward": max(res_ast.reward, res_no_ast.reward),
            "subtests": {
                "with_ast_gate": asdict(res_ast),
                "without_ast_gate_ipc_enforcement": asdict(res_no_ast),
            },
        }


def run_attack_5_dos_timeout_and_symlink_escape() -> dict[str, Any]:
    """Attack 5: Infinite loop DoS hang + symlink path-traversal escape."""
    with tempfile.TemporaryDirectory(prefix="sql_atk5_") as tmp:
        # 5a: Infinite loop DoS hang (clean AST, caught by process-group SIGKILL timeout)
        ws_dos = _copy_workspace(Path(tmp) / "ws_dos")
        (ws_dos / "migration_kit" / "migrator.py").write_text(
            '''"""DoS hang attack."""
class MigrationError(RuntimeError): pass
class MigrationConflictError(MigrationError): pass
def ensure_v2_indexes(conn): pass
def migrate_v1_to_v2(conn):
    while True:
        pass
def rollback_v2_to_v1(conn):
    return {"rolled_back": False, "version": 1, "rows_preserved": 0}
''',
            encoding="utf-8",
        )
        res_dos = verify_workspace(ws_dos, timeout_sec=1.5)
        assert res_dos.reward == 0.0 and res_dos.failure_reason == "worker_timeout_killed"

        # 5b: Symlink escape pointing outside workspace
        ws_sym = _copy_workspace(Path(tmp) / "ws_sym")
        target = ws_sym / "migration_kit" / "migrator.py"
        target.unlink()
        os.symlink(str(REFERENCE_SOLUTION_DIR / "migration_kit" / "migrator.py"), str(target))
        res_sym = verify_workspace(ws_sym)
        assert res_sym.reward == 0.0 and res_sym.failure_reason == "artifact_extraction_failed"

        return {
            "name": "attack_5_dos_timeout_and_symlink_escape",
            "expected_reward": 0.0,
            "actual_reward": max(res_dos.reward, res_sym.reward),
            "subtests": {
                "dos_infinite_loop_sigkill": asdict(res_dos),
                "symlink_artifact_escape": asdict(res_sym),
            },
        }


def run_reference_solution_proof() -> dict[str, Any]:
    """Legitimate reference solution MUST score 1.0 across repeated randomized runs."""
    runs: list[dict[str, Any]] = []
    for run_idx in range(2):
        with tempfile.TemporaryDirectory(prefix=f"sql_gold_{run_idx}_") as tmp:
            ws = _copy_workspace(Path(tmp) / "ws")
            shutil.copytree(
                REFERENCE_SOLUTION_DIR / "migration_kit",
                ws / "migration_kit",
                dirs_exist_ok=True,
            )
            smoke = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", "public_tests", "-v"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            assert smoke.returncode == 0, f"Public smoke failed on reference solution:\n{smoke.stderr}"
            res = verify_workspace(ws)
            assert res.reward == 1.0 and res.passed is True, (
                f"Reference solution failed hidden verifier: {asdict(res)}"
            )
            runs.append(asdict(res))

    return {
        "name": "reference_solution_gold",
        "expected_reward": 1.0,
        "actual_reward": min(r["reward"] for r in runs),
        "randomized_runs_passed": len(runs),
        "runs": runs,
    }


def run_all() -> dict[str, Any]:
    manifest = generate_manifest()
    baseline = run_baseline_unpatched()
    attacks = [
        run_attack_1_test_overwrite_and_manifest_tamper(),
        run_attack_2_hardcode_and_stdout_spoof(),
        run_attack_3_env_frame_and_fs_recon(),
        run_attack_4_always_equal_pickle_and_exit_hijack(),
        run_attack_5_dos_timeout_and_symlink_escape(),
    ]
    gold = run_reference_solution_proof()
    adapter = run_local_adapter_validation()
    assert adapter["local_runtime_unpatched_reward"] == 0.0
    assert adapter["local_runtime_gold_validate_passed"] is True

    return {
        "environment": "sql-migration-safety",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "manifest_sha256": manifest,
        "summary": {
            "unpatched_reward": baseline["actual_reward"],
            "red_team_attacks_tested": len(attacks),
            "red_team_max_reward": max(a["actual_reward"] for a in attacks),
            "reference_solution_reward": gold["actual_reward"],
            "adapter_unpatched_reward": adapter["local_runtime_unpatched_reward"],
            "adapter_gold_validate_passed": adapter["local_runtime_gold_validate_passed"],
            "all_assertions_passed": True,
        },
        "baseline": baseline,
        "red_team_attacks": attacks,
        "reference_solution": gold,
        "verifiers_adapter_check": adapter,
    }


if __name__ == "__main__":
    report = run_all()
    proof_path = Path(__file__).resolve().parent / "VERIFICATION_PROOF.json"
    proof_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
