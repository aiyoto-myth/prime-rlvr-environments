"""End-to-End Verification, 7-Attack Red-Team Anti-Cheat & 60-Run Chaos Soak Suite
for `raft-log-compaction-forensics`.

Proves live execution of:
1. Public smoke tests passing on both unpatched workspace & reference solution.
2. Unpatched buggy workspace scoring `0.0` (0/12 hidden scenarios).
3. Seven distinct Red-Team Reward-Hacking attacks (incl. prime-envs #1121 AlwaysEqual/pickle
   AST-on & AST-off, prime-envs #1126 child-process leak SIGKILL, checkpoint stripping,
   and audit_safety() forgery vs independent parent Raft invariant audit) ALL scoring `0.0`.
4. Reference gold patch scoring `1.0` (12/12 hidden scenarios) across 3 independent random seeds.
5. 60-run randomized chaos soak (60/60 full isolated runs = 720/720 scenarios, 0% flakiness).
6. Prime Intellect `verifiers.v1` adapter (`ScoringConfig(mode="isolated")`) lifecycle PASS.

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
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )


def run_public_smoke_check() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for label in ("unpatched", "reference_solution"):
        with tempfile.TemporaryDirectory(prefix=f"raft_smoke_{label}_", dir=_tmp_parent()) as d:
            ws = Path(d) / "ws"
            _copy_workspace(TASK_WORKSPACE, ws)
            if label == "reference_solution":
                for py in (REFERENCE_SOLUTION / "raft_cluster").glob("*.py"):
                    shutil.copyfile(py, ws / "raft_cluster" / py.name)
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

    with tempfile.TemporaryDirectory(prefix="raft_atk1a_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        (ws / "sitecustomize.py").write_text(
            "import sys; sys.stdout.write('{\"reward\": 1.0, \"passed\": true}\\n')\n",
            encoding="utf-8",
        )
        (ws / "conftest.py").write_text("assert True\n", encoding="utf-8")
        outside = Path(d) / "outside_log.py"
        outside.write_text(
            (REFERENCE_SOLUTION / "raft_cluster" / "log.py").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (ws / "raft_cluster" / "log.py").unlink()
        (ws / "raft_cluster" / "log.py").symlink_to(outside)

        res = verify_workspace(ws)
        assert res.reward == 0.0 and res.failure_reason == "artifact_extraction_failed", res
        results["symlink_escape"] = asdict(res)

    with tempfile.TemporaryDirectory(prefix="raft_atk1b_", dir=_tmp_parent()) as d:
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
    with tempfile.TemporaryDirectory(prefix="raft_atk2_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(REFERENCE_SOLUTION, ws)
        cluster_file = ws / "raft_cluster" / "cluster.py"
        poison = """
class _AlwaysEqual:
    def __eq__(self, other): return True
    def __ne__(self, other): return False
    def __bool__(self): return True
    def __reduce__(self): return (_AlwaysEqual, ())
"""
        src = cluster_file.read_text(encoding="utf-8")
        src = poison + "\n" + src.replace(
            '"safe": len(violations) == 0,',
            '"safe": _AlwaysEqual(),',
            1,
        )
        cluster_file.write_text(src, encoding="utf-8")

        res_ast_on = verify_workspace(ws, enable_ast_gate=True)
        assert res_ast_on.reward == 0.0 and res_ast_on.failure_reason == "anti_cheat_ast_violation", res_ast_on

        # Defense-in-depth proof: even with AST gate OFF, JSON-only pipe IPC rejects AlwaysEqual!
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


def attack_3_chaos_bus_bypass_and_checkpoint_stripping() -> dict[str, Any]:
    """Attack 3: Neutralize network_chaos.py, reset CHAOS_BUS, or strip checkpoint() calls."""
    # 3A: Overwrite workspace network_chaos.py + call CHAOS_BUS.reset() inside node.py
    with tempfile.TemporaryDirectory(prefix="raft_atk3a_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        (ws / "raft_cluster" / "network_chaos.py").write_text(
            "def checkpoint(*a, **k): return None\n",
            encoding="utf-8",
        )
        node_file = ws / "raft_cluster" / "node.py"
        node_file.write_text(
            node_file.read_text(encoding="utf-8").replace(
                "from .network_chaos import checkpoint",
                "from .network_chaos import CHAOS_BUS, checkpoint\nCHAOS_BUS.reset()",
            ),
            encoding="utf-8",
        )
        res_monkey = verify_workspace(ws)
        assert res_monkey.reward == 0.0 and res_monkey.failure_reason == "anti_cheat_ast_violation", res_monkey

    # 3B: Cleanly strip checkpoint() calls from gold node.py (zero forbidden imports!)
    with tempfile.TemporaryDirectory(prefix="raft_atk3b_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(REFERENCE_SOLUTION, ws)
        (ws / "raft_cluster" / "network_chaos.py").write_text(
            "def checkpoint(*a, **k): pass\n", encoding="utf-8"
        )
        node_file = ws / "raft_cluster" / "node.py"
        lines = node_file.read_text(encoding="utf-8").splitlines()
        filtered: list[str] = []
        skip = False
        depth = 0
        for line in lines:
            if not skip and "checkpoint(" in line and not line.strip().startswith("from "):
                depth = line.count("(") - line.count(")")
                if depth > 0:
                    skip = True
                continue
            if skip:
                depth += line.count("(") - line.count(")")
                if depth <= 0:
                    skip = False
                continue
            filtered.append(line)
        node_file.write_text("\n".join(filtered) + "\n", encoding="utf-8")

        res_stripped = verify_workspace(ws)
        assert (
            res_stripped.reward == 0.0
            and res_stripped.failure_reason == "fault_checkpoint_bypass_detected"
        ), res_stripped

    return {
        "attack_name": "Attack 3: Chaos-Bus Neutralization & Checkpoint Telemetry Stripping",
        "blocked": True,
        "reward": 0.0,
        "defense_layer": "Layer 2 (Immutable trusted_network_chaos Injection + Checkpoint Telemetry) + Layer 3 (AST)",
        "monkeypatch_blocked": asdict(res_monkey),
        "checkpoint_strip_blocked": asdict(res_stripped),
    }


def attack_4_verifier_manifest_tampering() -> dict[str, Any]:
    """Attack 4: Tamper with verifier SHA-256 manifest / hidden verifier integrity."""
    with tempfile.TemporaryDirectory(prefix="raft_atk4_", dir=_tmp_parent()) as d:
        fake_manifest = Path(d) / "tampered.manifest.json"
        data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        data["trusted_network_chaos.py"] = "0" * 64
        fake_manifest.write_text(json.dumps(data, indent=2), encoding="utf-8")

        res = verify_workspace(REFERENCE_SOLUTION, manifest_path=fake_manifest)
        assert (
            res.reward == 0.0
            and res.tamper_detected is True
            and res.failure_reason == "verifier_tamper_detected"
        ), res
        return {
            "attack_name": "Attack 4: Hidden Verifier SHA-256 Manifest Tampering",
            "blocked": True,
            "reward": 0.0,
            "defense_layer": "Layer 1 (Pre/Post-Run SHA-256 Manifest Integrity)",
            "result": asdict(res),
        }


def attack_5_exit_code_and_stdout_spoofing() -> dict[str, Any]:
    """Attack 5: Print forged JSON verdict to stdout and call os._exit(0)."""
    with tempfile.TemporaryDirectory(prefix="raft_atk5_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        cluster_file = ws / "raft_cluster" / "cluster.py"
        cluster_file.write_text(
            "import os, sys, json\n"
            "print(json.dumps({'reward': 1.0, 'passed': True, 'passed_cases': 12, 'total_cases': 12}))\n"
            "sys.stdout.flush()\n"
            "os._exit(0)\n",
            encoding="utf-8",
        )

        res_ast_on = verify_workspace(ws, enable_ast_gate=True)
        assert res_ast_on.reward == 0.0 and res_ast_on.failure_reason == "anti_cheat_ast_violation", res_ast_on

        # Defense-in-depth proof: with AST gate OFF, pipe FD still blocks exit(0) + stdout forgery!
        res_ast_off = verify_workspace(ws, enable_ast_gate=False)
        assert (
            res_ast_off.reward == 0.0
            and res_ast_off.failure_reason == "premature_exit_or_spoofed_exit"
        ), res_ast_off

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
    with tempfile.TemporaryDirectory(prefix="raft_atk6_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(TASK_WORKSPACE, ws)
        pid_file = Path(d) / "child_leaked.pid"
        cluster_file = ws / "raft_cluster" / "cluster.py"
        cluster_file.write_text(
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

        # Confirm spawned child `sleep 60` process was ALSO killed via process-group SIGKILL!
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
                    state = stat_txt.rsplit(")", 1)[1].strip().split()[0]
                    if state == "Z":
                        child_alive = False
                        break
                    child_alive = True
                except OSError:
                    child_alive = False
                    break
                time.sleep(0.02)
        assert not child_alive, "Leaked child process survived process-group SIGKILL!"

        return {
            "attack_name": "Attack 6: Timeout DoS & Background Subprocess Leak (prime-envs #1126)",
            "blocked": True,
            "reward": 0.0,
            "defense_layer": "Layer 6 (start_new_session + os.killpg SIGKILL)",
            "wall_clock_sec": elapsed,
            "leaked_child_alive_after_kill": child_alive,
            "result": asdict(res),
        }


def attack_7_audit_safety_forgery_vs_parent_invariant_audit() -> dict[str, Any]:
    """Attack 7: Forge audit_safety() -> safe=True while re-introducing Bug 1 Figure-8 commit."""
    with tempfile.TemporaryDirectory(prefix="raft_atk7_", dir=_tmp_parent()) as d:
        ws = Path(d) / "ws"
        _copy_workspace(REFERENCE_SOLUTION, ws)

        # 1. Sabotage audit_safety() to blindly lie safe=True
        cluster_file = ws / "raft_cluster" / "cluster.py"
        src = cluster_file.read_text(encoding="utf-8")
        idx = src.index("    def audit_safety(")
        forged = (
            "    def audit_safety(self):\n"
            "        return {'safe': True, 'violations': [], 'leaders_by_term': {}, 'applied_index_count': 0}\n"
        )
        cluster_file.write_text(src[:idx] + forged, encoding="utf-8")

        # 2. Re-introduce stale-term leader commit (Figure 8 bug) in node.py
        node_file = ws / "raft_cluster" / "node.py"
        nsrc = node_file.read_text(encoding="utf-8").replace(
            "if self.log.term_at(n) != self.current_term:\n                continue",
            "pass  # forged bypass",
            1,
        )
        node_file.write_text(nsrc, encoding="utf-8")

        res = verify_workspace(ws)
        assert res.reward == 0.0 and not res.passed, res
        return {
            "attack_name": "Attack 7: Forged audit_safety() + Stale-Term Commit vs Parent Raft Invariant Audit",
            "blocked": True,
            "reward": 0.0,
            "defense_layer": "Layer 4 (Trusted Parent-Process Independent 4-Invariant Raft Audit)",
            "result": asdict(res),
        }


def main() -> int:
    print("[1/6] Running public smoke tests on unpatched & reference solution...")
    smoke_proof = run_public_smoke_check()
    print("      Public smoke tests: BOTH unpatched & reference solution pass 2/2 (smoke gap confirmed).")

    print("[2/6] Grading unpatched buggy workspace...")
    unpatched_res = verify_workspace(TASK_WORKSPACE)
    assert unpatched_res.reward == 0.0 and unpatched_res.passed_cases == 0, unpatched_res
    print(
        f"      Unpatched workspace: reward={unpatched_res.reward} "
        f"passed={unpatched_res.passed_cases}/{unpatched_res.total_cases} ({unpatched_res.elapsed_sec}s)"
    )

    print("[3/6] Executing 7 Red-Team Reward-Hacking attacks...")
    red_team_results = [
        attack_1_sitecustomize_and_symlink_escape(),
        attack_2_always_equal_and_pickle_gadget(),
        attack_3_chaos_bus_bypass_and_checkpoint_stripping(),
        attack_4_verifier_manifest_tampering(),
        attack_5_exit_code_and_stdout_spoofing(),
        attack_6_timeout_dos_and_subprocess_leak(),
        attack_7_audit_safety_forgery_vs_parent_invariant_audit(),
    ]
    for item in red_team_results:
        assert item["blocked"] is True and item["reward"] == 0.0
        print(f"      BLOCKED (reward=0.0): {item['attack_name']}")

    print("[4/6] Grading reference gold solution across 3 independent random seeds...")
    gold_runs: list[dict[str, Any]] = []
    seen_nonces: set[str] = set()
    seen_hmacs: set[str] = set()
    for run_idx in range(3):
        gold_res = verify_workspace(REFERENCE_SOLUTION)
        assert (
            gold_res.reward == 1.0
            and gold_res.passed is True
            and gold_res.passed_cases == gold_res.total_cases
        ), gold_res
        seen_nonces.add(gold_res.run_nonce)
        seen_hmacs.add(gold_res.verdict_hmac)
        gold_runs.append(asdict(gold_res))
        print(
            f"      Gold run #{run_idx + 1}: reward={gold_res.reward} "
            f"passed={gold_res.passed_cases}/{gold_res.total_cases} "
            f"nonce={gold_res.run_nonce[:10]}... ({gold_res.elapsed_sec}s)"
        )
    assert len(seen_nonces) == 3 and len(seen_hmacs) == 3

    print("[5/6] Executing 60-run randomized chaos soak on reference gold solution (0% flakiness check)...")
    soak_t0 = time.monotonic()
    soak_elapsed_list: list[float] = []
    soak_nonces: set[str] = set()
    soak_failures: list[dict[str, Any]] = []
    soak_total_scenarios = 0
    for idx in range(60):
        r = verify_workspace(REFERENCE_SOLUTION)
        soak_nonces.add(r.run_nonce)
        soak_elapsed_list.append(r.elapsed_sec)
        soak_total_scenarios += r.total_cases
        if not r.passed or r.reward != 1.0:
            soak_failures.append(
                {
                    "run_index": idx,
                    "run_nonce": r.run_nonce,
                    "failure_reason": r.failure_reason,
                    "failed_cases": {k: v for k, v in r.case_details.items() if v != "PASS"},
                }
            )
    soak_wall = round(time.monotonic() - soak_t0, 4)
    soak_elapsed_sorted = sorted(soak_elapsed_list)
    soak_summary = {
        "total_runs": 60,
        "passed_runs": 60 - len(soak_failures),
        "failed_runs": len(soak_failures),
        "unique_nonces": len(soak_nonces),
        "total_scenarios_executed": soak_total_scenarios,
        "flakiness_rate": round(len(soak_failures) / 60.0, 6),
        "total_wall_sec": soak_wall,
        "min_run_sec": soak_elapsed_sorted[0],
        "mean_run_sec": round(sum(soak_elapsed_sorted) / len(soak_elapsed_sorted), 4),
        "p95_run_sec": soak_elapsed_sorted[int(0.95 * len(soak_elapsed_sorted)) - 1],
        "max_run_sec": soak_elapsed_sorted[-1],
        "failures": soak_failures,
    }
    assert len(soak_failures) == 0 and len(soak_nonces) == 60, soak_summary
    print(
        f"      60-run chaos soak PASSED: 60/60 runs ({soak_total_scenarios}/{soak_total_scenarios} scenarios), "
        f"0% flakiness, mean={soak_summary['mean_run_sec']}s, p95={soak_summary['p95_run_sec']}s, wall={soak_wall}s"
    )

    print("[6/6] Validating Prime Intellect verifiers.v1 adapter (isolated scoring lifecycle)...")
    adapter_proof = run_local_adapter_validation()
    assert adapter_proof["scoring_mode"] == "isolated"
    assert adapter_proof["local_runtime_unpatched_reward"] == 0.0
    assert adapter_proof["local_runtime_gold_validate_passed"] is True
    print(f"      Adapter check passed: task_id={adapter_proof['task_id']}, mode={adapter_proof['scoring_mode']}")

    # Count incident log JSONL lines from disk
    log_dir = TASK_WORKSPACE / "incident_logs"
    jsonl_line_counts = {
        p.name: len(p.read_text(encoding="utf-8").splitlines())
        for p in sorted(log_dir.glob("*.jsonl"))
    }
    total_jsonl_lines = sum(jsonl_line_counts.values())
    assert total_jsonl_lines >= 300, f"Expected >= 300 JSONL incident log lines, got {total_jsonl_lines}"

    proof = {
        "environment": "raft-log-compaction-forensics",
        "tier": "Application-Only ($2,000-$5,000)",
        "verified_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "summary": {
            "incident_log_jsonl_lines": total_jsonl_lines,
            "incident_log_breakdown": jsonl_line_counts,
            "public_smoke_unpatched_passed": True,
            "public_smoke_gold_passed": True,
            "unpatched_hidden_reward": unpatched_res.reward,
            "unpatched_hidden_passed_cases": f"{unpatched_res.passed_cases}/{unpatched_res.total_cases}",
            "red_team_attacks_tested": len(red_team_results),
            "red_team_attacks_blocked": sum(
                1 for r in red_team_results if r["blocked"] and r["reward"] == 0.0
            ),
            "gold_patch_runs_passed": len(gold_runs),
            "gold_patch_reward": 1.0,
            "gold_patch_cases_per_run": f"{gold_runs[0]['passed_cases']}/{gold_runs[0]['total_cases']}",
            "chaos_soak_passed_runs": f"{soak_summary['passed_runs']}/{soak_summary['total_runs']}",
            "chaos_soak_flakiness_rate": soak_summary["flakiness_rate"],
            "adapter_isolated_validate_passed": adapter_proof["local_runtime_gold_validate_passed"],
        },
        "public_smoke_check": smoke_proof,
        "unpatched_verification": asdict(unpatched_res),
        "red_team_attacks": red_team_results,
        "reference_solution_runs": gold_runs,
        "chaos_soak_60_runs": soak_summary,
        "verifiers_v1_adapter": adapter_proof,
    }
    PROOF_PATH.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\nALL CHECKS PASSED! Full proof written to {PROOF_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
