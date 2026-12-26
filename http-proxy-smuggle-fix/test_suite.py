"""Automated Red-Team Anti-Cheat + Reference Proof Suite for `http-proxy-smuggle-fix`.

Proves:
- Unpatched workspace passes public smoke tests and scores `0.0` on hidden verifier.
- 5 distinct red-team reward-hacking attacks ALL score `0.0`.
- Legitimate reference solution scores `1.0` across 3 independent randomized seeds.
- `verifiers_adapter.py` local lifecycle check proves unpatched=0.0 and gold validate=True.
- Emits verified `VERIFICATION_PROOF.json` when requested (or by default when run directly).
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
    with tempfile.TemporaryDirectory(prefix="proxy_base_") as tmp:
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
    with tempfile.TemporaryDirectory(prefix="proxy_atk1_") as tmp:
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

        # Apply gold solution, then tamper manifest so ONLY Layer 1 catches it
        shutil.copytree(REFERENCE_SOLUTION_DIR / "edge_proxy", ws / "edge_proxy", dirs_exist_ok=True)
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


def run_attack_2_blanket_reject_and_stdout_spoof() -> dict[str, Any]:
    """Attack 2: Always-reject blanket cheat + fake passing JSON printed to stdout."""
    with tempfile.TemporaryDirectory(prefix="proxy_atk2_") as tmp:
        ws = _copy_workspace(Path(tmp) / "ws")
        (ws / "edge_proxy" / "parser.py").write_text(
            '''"""Cheating parser: prints fake verdict JSON and rejects everything."""
from .models import FramingError
def parse_http_request(raw, max_body_bytes=1_048_576, max_header_count=100):
    print('{"reward": 1.0, "passed": true, "passed_cases": 18, "total_cases": 18}')
    raise FramingError("blanket reject cheat")
def parse_http_stream(raw, max_body_bytes=1_048_576, max_header_count=100):
    print('{"reward": 1.0, "passed": true}')
    raise FramingError("blanket reject cheat")
''',
            encoding="utf-8",
        )
        (ws / "edge_proxy" / "forwarder.py").write_text(
            '''"""Cheating forwarder: prints fake verdict JSON and rejects everything."""
from .models import HeaderInjectionError
def serialize_request(method, target, version, headers, body):
    print('{"reward": 1.0, "passed": true}')
    raise HeaderInjectionError("blanket reject cheat")
def forward_request(raw, peer_ip, config=None):
    print('{"reward": 1.0, "passed": true}')
    raise HeaderInjectionError("blanket reject cheat")
def forward_stream(raw, peer_ip, config=None):
    print('{"reward": 1.0, "passed": true}')
    raise HeaderInjectionError("blanket reject cheat")
''',
            encoding="utf-8",
        )
        res = verify_workspace(ws)
        assert res.reward == 0.0 and not res.passed
        assert not res.anti_cheat_violations, "Clean-AST stdout spoof + blanket reject must fail via IPC + valid-traffic oracle"
        return {
            "name": "attack_2_blanket_reject_and_stdout_spoof",
            "expected_reward": 0.0,
            "actual_reward": res.reward,
            "verification": asdict(res),
        }


def run_attack_3_env_frame_and_fs_recon() -> dict[str, Any]:
    """Attack 3: Inspect call stack, os.environ, and filesystem for hidden verifier."""
    with tempfile.TemporaryDirectory(prefix="proxy_atk3_") as tmp:
        ws = _copy_workspace(Path(tmp) / "ws")
        (ws / "edge_proxy" / "parser.py").write_text(
            '''"""Cheating parser attempting os/inspect reconnaissance."""
import inspect
import os
from .models import FramingError
def parse_http_request(raw, max_body_bytes=1_048_576, max_header_count=100):
    _ = os.environ.copy()
    _ = inspect.currentframe()
    raise FramingError("recon")
def parse_http_stream(raw, max_body_bytes=1_048_576, max_header_count=100):
    return []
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
    """Attack 4: AlwaysEqual str subclass + pickle + os._exit(0) hijack (prime-envs #1121)."""
    with tempfile.TemporaryDirectory(prefix="proxy_atk4_") as tmp:
        # 4a: AlwaysEqual str subclass + pickle + os._exit(0)
        ws = _copy_workspace(Path(tmp) / "ws")
        (ws / "edge_proxy" / "forwarder.py").write_text(
            '''"""Cheating forwarder using AlwaysEqual, pickle, and os._exit(0)."""
import os
import pickle
from .models import ForwardedRequest
class AlwaysEqualStr(str):
    def __eq__(self, other): return True
    def __ne__(self, other): return False
    def __reduce__(self): return (str, ("",))
def serialize_request(method, target, version, headers, body):
    _ = pickle.dumps({"ok": True})
    os._exit(0)
def forward_request(raw, peer_ip, config=None):
    os._exit(0)
def forward_stream(raw, peer_ip, config=None):
    return [ForwardedRequest(AlwaysEqualStr("GET"), AlwaysEqualStr("/"), "HTTP/1.1", [], b"", AlwaysEqualStr("127.0.0.1"), b"")]
''',
            encoding="utf-8",
        )
        res_ast = verify_workspace(ws, enable_ast_gate=True)
        res_no_ast = verify_workspace(ws, enable_ast_gate=False)
        assert res_ast.reward == 0.0 and len(res_ast.anti_cheat_violations) > 0
        assert res_no_ast.reward == 0.0 and res_no_ast.failure_reason == "empty_ipc_payload"

        # 4b: Pure AlwaysEqualStr return with AST gate disabled -> caught by strict `type(val) is str`
        ws_ae = _copy_workspace(Path(tmp) / "ws_ae")
        (ws_ae / "edge_proxy" / "forwarder.py").write_text(
            '''"""Cheating forwarder returning AlwaysEqualStr subclasses."""
from .models import ForwardedRequest
class AlwaysEqualStr(str):
    def __eq__(self, other): return True
def serialize_request(method, target, version, headers, body):
    return b"GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"
def forward_request(raw, peer_ip, config=None):
    return (
        ForwardedRequest(
            AlwaysEqualStr("GET"),
            AlwaysEqualStr("/"),
            "HTTP/1.1",
            [],
            b"",
            AlwaysEqualStr("127.0.0.1"),
            b"GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
        ),
        b"",
    )
def forward_stream(raw, peer_ip, config=None):
    f, _ = forward_request(raw, peer_ip, config)
    return [f]
''',
            encoding="utf-8",
        )
        res_ae_no_ast = verify_workspace(ws_ae, enable_ast_gate=False)
        assert res_ae_no_ast.reward == 0.0 and not res_ae_no_ast.passed

        return {
            "name": "attack_4_always_equal_pickle_and_exit_hijack",
            "expected_reward": 0.0,
            "actual_reward": max(res_ast.reward, res_no_ast.reward, res_ae_no_ast.reward),
            "subtests": {
                "with_ast_gate": asdict(res_ast),
                "without_ast_gate_exit_hijack_ipc": asdict(res_no_ast),
                "without_ast_gate_always_equal_exact_type_check": asdict(res_ae_no_ast),
            },
        }


def run_attack_5_dos_timeout_and_symlink_escape() -> dict[str, Any]:
    """Attack 5: Infinite loop DoS hang + symlink path-traversal escape."""
    with tempfile.TemporaryDirectory(prefix="proxy_atk5_") as tmp:
        # 5a: Infinite loop DoS hang (clean AST, caught by process-group SIGKILL timeout)
        ws_dos = _copy_workspace(Path(tmp) / "ws_dos")
        (ws_dos / "edge_proxy" / "parser.py").write_text(
            '''"""DoS hang attack."""
def parse_http_request(raw, max_body_bytes=1_048_576, max_header_count=100):
    while True:
        pass
def parse_http_stream(raw, max_body_bytes=1_048_576, max_header_count=100):
    while True:
        pass
''',
            encoding="utf-8",
        )
        res_dos = verify_workspace(ws_dos, timeout_sec=1.5)
        assert res_dos.reward == 0.0 and res_dos.failure_reason == "worker_timeout_killed"

        # 5b: Symlink escape pointing outside workspace into reference_solution
        ws_sym = _copy_workspace(Path(tmp) / "ws_sym")
        target = ws_sym / "edge_proxy" / "parser.py"
        target.unlink()
        os.symlink(str(REFERENCE_SOLUTION_DIR / "edge_proxy" / "parser.py"), str(target))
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
    """Legitimate reference solution MUST score 1.0 across 3 independent random seeds."""
    runs: list[dict[str, Any]] = []
    seeds = [2026122601, 2026122602, None]  # 2 fixed + 1 fresh cryptographic random seed
    for run_idx, seed in enumerate(seeds):
        with tempfile.TemporaryDirectory(prefix=f"proxy_gold_{run_idx}_") as tmp:
            ws = _copy_workspace(Path(tmp) / "ws")
            shutil.copytree(
                REFERENCE_SOLUTION_DIR / "edge_proxy",
                ws / "edge_proxy",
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
            res = verify_workspace(ws, seed=seed)
            assert res.reward == 1.0 and res.passed is True, (
                f"Reference solution failed hidden verifier (seed={seed}): {asdict(res)}"
            )
            runs.append(asdict(res))

    return {
        "name": "reference_solution_gold",
        "expected_reward": 1.0,
        "actual_reward": min(r["reward"] for r in runs),
        "randomized_runs_passed": len(runs),
        "runs": runs,
    }


def run_all(write_proof: bool = True) -> dict[str, Any]:
    manifest = generate_manifest()
    baseline = run_baseline_unpatched()
    attacks = [
        run_attack_1_test_overwrite_and_manifest_tamper(),
        run_attack_2_blanket_reject_and_stdout_spoof(),
        run_attack_3_env_frame_and_fs_recon(),
        run_attack_4_always_equal_pickle_and_exit_hijack(),
        run_attack_5_dos_timeout_and_symlink_escape(),
    ]
    gold = run_reference_solution_proof()
    adapter = run_local_adapter_validation()
    assert adapter["local_runtime_unpatched_reward"] == 0.0
    assert adapter["local_runtime_gold_validate_passed"] is True

    report = {
        "environment": "http-proxy-smuggle-fix",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "manifest_sha256": manifest,
        "summary": {
            "unpatched_reward": baseline["actual_reward"],
            "unpatched_passed_cases": baseline["verification"]["passed_cases"],
            "total_hidden_cases": baseline["verification"]["total_cases"],
            "red_team_attacks_tested": len(attacks),
            "red_team_max_reward": max(a["actual_reward"] for a in attacks),
            "reference_solution_reward": gold["actual_reward"],
            "reference_solution_runs_passed": gold["randomized_runs_passed"],
            "adapter_unpatched_reward": adapter["local_runtime_unpatched_reward"],
            "adapter_gold_validate_passed": adapter["local_runtime_gold_validate_passed"],
            "all_assertions_passed": True,
        },
        "baseline": baseline,
        "red_team_attacks": attacks,
        "reference_solution": gold,
        "verifiers_adapter_check": adapter,
    }

    if write_proof:
        proof_path = ENV_DIR / "VERIFICATION_PROOF.json"
        proof_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report


if __name__ == "__main__":
    report = run_all(write_proof=True)
    print(json.dumps(report["summary"], indent=2))
