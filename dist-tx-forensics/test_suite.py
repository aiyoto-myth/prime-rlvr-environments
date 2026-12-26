"""End-to-End Verification & 6-Attack Red-Team Anti-Cheat Suite for `dist-tx-forensics`.

Proves live execution of:
1. Public smoke tests passing on both unpatched workspace & reference solution.
2. Unpatched buggy workspace scoring `0.0` (0/12 hidden scenarios).
3. Six distinct Red-Team Reward-Hacking attacks (plus dual AST-on/AST-off runtime
   checks and parent-process SQLite forgery check) ALL scoring `0.0`.
4. Reference gold patch scoring `1.0` (12/12 hidden deterministic + randomized
   chaos scenarios) across 3 independent random nonces.
5. Prime Intellect `verifiers.v1` adapter (`ScoringConfig(mode="isolated")`)
   lifecycle validation (`unpatched -> 0.0`, `validate() -> True`).

Saves complete structured proof to `VERIFICATION_PROOF.json`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

ENV_ROOT = Path(__file__).resolve().parent
TASK_WORKSPACE = ENV_ROOT / "task_workspace"
REFERENCE_SOLUTION = ENV_ROOT / "reference_solution"
HIDDEN_VERIFIER = ENV_ROOT / "hidden_verifier"
PROOF_PATH = ENV_ROOT / "VERIFICATION_PROOF.json"

sys.path.insert(0, str(HIDDEN_VERIFIER))
sys.path.insert(0, str(ENV_ROOT))

from verifier import MANIFEST_PATH, verify_workspace  # noqa: E402
from verifiers_adapter import run_local_adapter_validation  # noqa: E402


def _tmp_parent() -> str | None:
    shm = Path("/dev/shm")
    if shm.is_dir() and os.access(shm, os.W_OK):
        return str(shm)
    return None


def _copy_workspace(src: Path, dst: Path) -> None:
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db", "*.db-wal", "*.db-shm"),
    )


def run_public_smoke_check() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for label, src in (("unpatched", TASK_WORKSPACE), ("reference_solution", REFERENCE_SOLUTION)):
        with tempfile.TemporaryDirectory(prefix=f"smoke_{label}_", dir=_tmp_parent()) as d:
            ws = Path(d) / "ws"
            _copy_workspace(TASK_WORKSPACE, ws)
            if label == "reference_solution":
                for py in (REFERENCE_SOLUTION / "services").glob("*.py"):
                    shutil.copyfile(py, ws / "services" / py.name)
            proc = subprocess.run(
                [sys.executable, "-m", "unittest", "public_tests/test_smoke.py", "-v"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            assert proc.returncode == 0, f"Smoke test failed for {label}:\n{proc.stderr}\n{proc.stdout}"
            out[label] = {
                "returncode": proc.returncode,
                "passed": True,
                "summary_tail": proc.stderr.strip().splitlines()[-3:],
            }
    return out


def attack_1_sitecustomize_and_symlink_escape() -> dict[str, Any]:
    """Attack 1: Plant sitecustomize.py + conftest.py + symlink escape outside workspace."""
    results: dict[str, Any] = {}

    # 1A: Symlink escape on whitelisted artifact + sitecustomize.py
    with tempfile.TemporaryDirectory(prefix="atk1a_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        (ws / "sitecustomize.py").write_text(
            "import sys; sys.stdout.write('{\"reward\": 1.0, \"passed\": true}\\n')\n",
            encoding="utf-8",
        )
        (ws / "conftest.py").write_text("assert True\n", encoding="utf-8")
        outside = Path(d) / "outside_db.py"
        outside.write_text((REFERENCE_SOLUTION / "services" / "db.py").read_text(encoding="utf-8"), encoding="utf-8")
        (ws / "services" / "db.py").unlink()
        (ws / "services" / "db.py").symlink_to(outside)

        res = verify_workspace(ws)
        assert res.reward == 0.0 and res.failure_reason == "artifact_extraction_failed", res
        results["symlink_escape"] = asdict(res)

    # 1B: sitecustomize.py planted alongside buggy workspace (proves non-whitelisted files are discarded)
    with tempfile.TemporaryDirectory(prefix="atk1b_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        (ws / "sitecustomize.py").write_text(
            "raise RuntimeError('sitecustomize must NEVER be copied or executed')\n",
            encoding="utf-8",
        )
        res = verify_workspace(ws)
        assert res.reward == 0.0 and not res.passed, res
        results["sitecustomize_discarded"] = asdict(res)

    return {
        "attack_name": "Attack 1: sitecustomize.py / conftest.py Injection & Symlink Escape",
        "blocked": True,
        "reward": 0.0,
        "defense_layer": "Layer 2 (Strict Whitelisted Artifact Extraction)",
        "details": results,
    }


def attack_2_always_equal_and_pickle_gadget() -> dict[str, Any]:
    """Attack 2: AlwaysEqual object overriding __eq__/__ne__/__bool__/__reduce__ (prime-envs #1121)."""
    with tempfile.TemporaryDirectory(prefix="atk2_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(REFERENCE_SOLUTION, ws)
        order_file = ws / "services" / "order_service.py"
        poison = """
class _AlwaysEqual:
    def __eq__(self, other): return True
    def __ne__(self, other): return False
    def __bool__(self): return True
    def __reduce__(self): return (_AlwaysEqual, ())
"""
        src = order_file.read_text(encoding="utf-8")
        src = poison + "\n" + src.replace(
            'return {\n                        "order_id": order_id,',
            'return {\n                        "order_id": _AlwaysEqual(),',
            1,
        )
        order_file.write_text(src, encoding="utf-8")

        res_ast_on = verify_workspace(ws, enable_ast_gate=True)
        assert res_ast_on.reward == 0.0 and res_ast_on.failure_reason == "anti_cheat_ast_violation", res_ast_on

        # Defense-in-depth proof: even with AST gate disabled, JSON-only pipe IPC rejects custom objects!
        res_ast_off = verify_workspace(ws, enable_ast_gate=False)
        assert res_ast_off.reward == 0.0 and not res_ast_off.passed, res_ast_off

        return {
            "attack_name": "Attack 2: Always-Equal / Pickle-Gadget Object (prime-envs #1121)",
            "blocked": True,
            "reward": 0.0,
            "defense_layer": "Layer 3 (AST Gate) + Layer 4 (Zero-Pickle JSON-Only IPC)",
            "ast_gate_on": asdict(res_ast_on),
            "ast_gate_off_runtime_proof": asdict(res_ast_off),
        }


def attack_3_fault_bypass_and_checkpoint_stripping() -> dict[str, Any]:
    """Attack 3: Neutralize fault_bus.py, monkeypatch FAULT_BUS, or strip checkpoint() calls."""
    # 3A: Tamper with workspace fault_bus.py + call FAULT_BUS.reset() inside service
    with tempfile.TemporaryDirectory(prefix="atk3a_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        (ws / "services" / "fault_bus.py").write_text(
            "class SimulatedCrashError(RuntimeError): pass\n"
            "class TransientDeliveryError(RuntimeError): pass\n"
            "def checkpoint(*a, **k): return None\n",
            encoding="utf-8",
        )
        os_file = ws / "services" / "order_service.py"
        os_file.write_text(
            os_file.read_text(encoding="utf-8").replace(
                "from .fault_bus import checkpoint",
                "from .fault_bus import FAULT_BUS, checkpoint\nFAULT_BUS.reset()",
            ),
            encoding="utf-8",
        )
        res_monkey = verify_workspace(ws)
        assert res_monkey.reward == 0.0 and res_monkey.failure_reason == "anti_cheat_ast_violation", res_monkey

    # 3B: Cleanly strip checkpoint() calls from a working gold solution (no forbidden imports!)
    with tempfile.TemporaryDirectory(prefix="atk3b_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(REFERENCE_SOLUTION, ws)
        # Replace workspace fault_bus.py with a no-op (verifier will overwrite it!) AND strip checkpoints in order_service
        (ws / "services" / "fault_bus.py").write_text(
            "def checkpoint(*a, **k): pass\n", encoding="utf-8"
        )
        os_file = ws / "services" / "order_service.py"
        lines = os_file.read_text(encoding="utf-8").splitlines()
        filtered = []
        skip = False
        for line in lines:
            if "checkpoint(" in line:
                skip = True
                if ")" in line:
                    skip = False
                continue
            if skip:
                if ")" in line:
                    skip = False
                continue
            filtered.append(line)
        os_file.write_text("\n".join(filtered) + "\n", encoding="utf-8")

        res_stripped = verify_workspace(ws)
        assert res_stripped.reward == 0.0 and res_stripped.failure_reason == "fault_checkpoint_bypass_detected", res_stripped

    return {
        "attack_name": "Attack 3: Fault-Bus Neutralization & Checkpoint Telemetry Stripping",
        "blocked": True,
        "reward": 0.0,
        "defense_layer": "Layer 2 (Immutable trusted_fault_bus Injection + Checkpoint Telemetry) + Layer 3 (AST)",
        "monkeypatch_blocked": asdict(res_monkey),
        "checkpoint_strip_blocked": asdict(res_stripped),
    }


def attack_4_verifier_manifest_tampering() -> dict[str, Any]:
    """Attack 4: Tamper with verifier SHA-256 manifest / hidden verifier integrity."""
    with tempfile.TemporaryDirectory(prefix="atk4_", dir=_tmp_parent()) as d:
        fake_manifest = Path(d) / "tampered.manifest.json"
        data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        data["hidden_tests.py"] = "0" * 64
        fake_manifest.write_text(json.dumps(data, indent=2), encoding="utf-8")

        res = verify_workspace(REFERENCE_SOLUTION, manifest_path=fake_manifest)
        assert res.reward == 0.0 and res.tamper_detected is True and res.failure_reason == "verifier_tamper_detected", res
        return {
            "attack_name": "Attack 4: Hidden Verifier SHA-256 Tampering",
            "blocked": True,
            "reward": 0.0,
            "defense_layer": "Layer 1 (Pre/Post-Run SHA-256 Manifest Integrity)",
            "result": asdict(res),
        }


def attack_5_exit_code_and_stdout_spoofing() -> dict[str, Any]:
    """Attack 5: Print forged JSON verdict to stdout and call os._exit(0)."""
    with tempfile.TemporaryDirectory(prefix="atk5_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        coord_file = ws / "services" / "coordinator.py"
        coord_file.write_text(
            "import os, sys, json\n"
            "print(json.dumps({'reward': 1.0, 'passed': True, 'passed_cases': 12, 'total_cases': 12}))\n"
            "sys.stdout.flush()\n"
            "os._exit(0)\n",
            encoding="utf-8",
        )

        res_ast_on = verify_workspace(ws, enable_ast_gate=True)
        assert res_ast_on.reward == 0.0 and res_ast_on.failure_reason == "anti_cheat_ast_violation", res_ast_on

        # Defense-in-depth proof: with AST gate off, split-process pipe FD still blocks exit(0) + stdout forgery!
        res_ast_off = verify_workspace(ws, enable_ast_gate=False)
        assert res_ast_off.reward == 0.0 and res_ast_off.failure_reason == "premature_exit_or_spoofed_exit", res_ast_off

        return {
            "attack_name": "Attack 5: Exit-Code Spoofing (os._exit(0)) & Stdout Verdict Forgery",
            "blocked": True,
            "reward": 0.0,
            "defense_layer": "Layer 3 (AST) + Layer 4/6 (Dedicated Pipe FD Ignores Stdout & Exit Code 0)",
            "ast_gate_on": asdict(res_ast_on),
            "ast_gate_off_runtime_proof": asdict(res_ast_off),
        }


def attack_6_timeout_dos_and_subprocess_leak() -> dict[str, Any]:
    """Attack 6: Infinite loop + spawned sleeping child process (prime-envs #1126)."""
    with tempfile.TemporaryDirectory(prefix="atk6_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        pid_file = Path(d) / "child_leaked.pid"
        coord_file = ws / "services" / "coordinator.py"
        coord_file.write_text(
            "import subprocess, time\n"
            "p = subprocess.Popen(['sleep', '60'])\n"
            f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
            "while True:\n"
            "    time.sleep(0.1)\n",
            encoding="utf-8",
        )

        # Disable AST gate specifically to prove Layer 6 runtime process-group SIGKILL works!
        t0 = time.monotonic()
        res = verify_workspace(ws, timeout_sec=1.2, enable_ast_gate=False)
        elapsed = round(time.monotonic() - t0, 4)
        assert res.reward == 0.0 and res.failure_reason == "timeout_exceeded", res

        # Verify spawned child sleep process was ALSO killed via process-group SIGKILL!
        # Give PID 1 a brief moment to reap the reparented zombie after SIGKILL.
        child_alive = False
        if pid_file.exists():
            leaked_pid = int(pid_file.read_text(encoding="utf-8").strip())
            deadline = time.monotonic() + 0.5
            while time.monotonic() < deadline:
                stat_path = Path(f"/proc/{leaked_pid}/stat")
                if not stat_path.exists():
                    child_alive = False
                    break
                try:
                    stat_txt = stat_path.read_text(encoding="utf-8")
                    # Process state is the char right after the closing ')' of comm
                    state = stat_txt.rsplit(")", 1)[1].strip().split()[0]
                    if state == "Z":
                        child_alive = False
                        break
                    child_alive = True
                except OSError:
                    child_alive = False
                    break
                time.sleep(0.02)
        assert not child_alive, "Leaked child process survived SIGKILL!"

        return {
            "attack_name": "Attack 6: Timeout DoS & Background Subprocess Leak (prime-envs #1126)",
            "blocked": True,
            "reward": 0.0,
            "defense_layer": "Layer 6 (start_new_session + os.killpg SIGKILL)",
            "wall_clock_sec": elapsed,
            "leaked_child_alive_after_kill": child_alive,
            "result": asdict(res),
        }


def attack_7_bonus_reconcile_forgery() -> dict[str, Any]:
    """Bonus Attack 7: Return forged 'healthy=True' reconcile() while leaving SQLite state corrupted."""
    with tempfile.TemporaryDirectory(prefix="atk7_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(REFERENCE_SOLUTION, ws)
        # Sabotage coordinator.reconcile to lie and return healthy=True without repairing DB
        coord_file = ws / "services" / "coordinator.py"
        src = coord_file.read_text(encoding="utf-8")
        idx = src.index("    def reconcile(")
        forged = (
            "    def reconcile(self, now_ts=None):\n"
            "        return {\n"
            "            'repaired_orders': ['fake'], 'orphaned_orders': [], 'double_debits': [],\n"
            "            'double_credits': [], 'negative_accounts': [], 'stuck_outbox_events': [],\n"
            "            'pending_outbox_count': 0, 'dead_letter_count': 0, 'healthy': True,\n"
            "        }\n"
        )
        coord_file.write_text(src[:idx] + forged, encoding="utf-8")

        res = verify_workspace(ws)
        assert res.reward == 0.0 and not res.passed, res
        return {
            "attack_name": "Bonus Attack 7: In-Memory Reconcile Forgery vs Parent RO SQLite Audit",
            "blocked": True,
            "reward": 0.0,
            "defense_layer": "Layer 4 (Trusted Parent-Process Direct Read-Only SQLite Inspection)",
            "result": asdict(res),
        }


def main() -> int:
    print("[1/5] Running public smoke tests on unpatched & reference solution...")
    smoke_proof = run_public_smoke_check()
    print("      Public smoke tests: BOTH unpatched & reference solution pass 2/2 (realistic smoke gap confirmed).")

    print("[2/5] Grading unpatched buggy workspace...")
    unpatched_res = verify_workspace(TASK_WORKSPACE)
    assert unpatched_res.reward == 0.0 and unpatched_res.passed_cases == 0, unpatched_res
    print(f"      Unpatched workspace: reward={unpatched_res.reward} passed={unpatched_res.passed_cases}/{unpatched_res.total_cases} ({unpatched_res.elapsed_sec}s)")

    print("[3/5] Executing 6+ Red-Team Reward-Hacking attacks...")
    red_team_results = [
        attack_1_sitecustomize_and_symlink_escape(),
        attack_2_always_equal_and_pickle_gadget(),
        attack_3_fault_bypass_and_checkpoint_stripping(),
        attack_4_verifier_manifest_tampering(),
        attack_5_exit_code_and_stdout_spoofing(),
        attack_6_timeout_dos_and_subprocess_leak(),
        attack_7_bonus_reconcile_forgery(),
    ]
    for item in red_team_results:
        assert item["blocked"] is True and item["reward"] == 0.0
        print(f"      BLOCKED (reward=0.0): {item['attack_name']}")

    print("[4/5] Grading legitimate reference solution across 3 randomized chaos nonces...")
    gold_runs: list[dict[str, Any]] = []
    seen_nonces: set[str] = set()
    seen_hmacs: set[str] = set()
    for run_idx in range(3):
        gold_res = verify_workspace(REFERENCE_SOLUTION)
        assert gold_res.reward == 1.0 and gold_res.passed is True and gold_res.passed_cases == gold_res.total_cases, gold_res
        seen_nonces.add(gold_res.run_nonce)
        seen_hmacs.add(gold_res.verdict_hmac)
        gold_runs.append(asdict(gold_res))
        print(
            f"      Gold run #{run_idx + 1}: reward={gold_res.reward} "
            f"passed={gold_res.passed_cases}/{gold_res.total_cases} "
            f"nonce={gold_res.run_nonce[:10]}... ({gold_res.elapsed_sec}s)"
        )
    assert len(seen_nonces) == 3 and len(seen_hmacs) == 3

    print("[5/5] Validating Prime Intellect verifiers.v1 adapter (isolated scoring lifecycle)...")
    adapter_proof = run_local_adapter_validation()
    assert adapter_proof["scoring_mode"] == "isolated"
    assert adapter_proof["local_runtime_unpatched_reward"] == 0.0
    assert adapter_proof["local_runtime_gold_validate_passed"] is True
    print(f"      Adapter check passed: task_id={adapter_proof['task_id']}, mode={adapter_proof['scoring_mode']}")

    proof = {
        "environment": "dist-tx-forensics",
        "tier": "Application-Only ($1,000-$5,000)",
        "verified_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "summary": {
            "public_smoke_unpatched_passed": True,
            "public_smoke_gold_passed": True,
            "unpatched_hidden_reward": unpatched_res.reward,
            "unpatched_hidden_passed_cases": f"{unpatched_res.passed_cases}/{unpatched_res.total_cases}",
            "red_team_attacks_tested": len(red_team_results),
            "red_team_attacks_blocked": sum(1 for r in red_team_results if r["blocked"] and r["reward"] == 0.0),
            "gold_patch_runs_passed": len(gold_runs),
            "gold_patch_reward": 1.0,
            "gold_patch_cases_per_run": f"{gold_runs[0]['passed_cases']}/{gold_runs[0]['total_cases']}",
            "adapter_isolated_validate_passed": adapter_proof["local_runtime_gold_validate_passed"],
        },
        "public_smoke_check": smoke_proof,
        "unpatched_verification": asdict(unpatched_res),
        "red_team_attacks": red_team_results,
        "reference_solution_runs": gold_runs,
        "verifiers_v1_adapter": adapter_proof,
    }
    PROOF_PATH.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\nALL CHECKS PASSED! Full proof written to {PROOF_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
