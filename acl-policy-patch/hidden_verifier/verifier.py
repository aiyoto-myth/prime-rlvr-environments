"""Trusted Anti-Reward-Hacking Verifier for `acl-policy-patch`.

Implements defense-in-depth aligned with Prime Intellect `verifiers.v1`
isolated grading (`ScoringConfig(mode="isolated")`):
1. SHA-256 anti-tamper manifest verification of hidden verifier files (pre & post).
2. Strict whitelisted artifact extraction (`policy_engine/*.py` only) into a fresh staging dir.
3. AST static anti-cheat scan (blocks AlwaysEqual dunders, builtins/sys.modules patching,
   os._exit, frame inspection, and forbidden imports).
4. Split-process isolated execution (`python3 -I`, scrubbed env, dedicated OS IPC pipe FD,
   process-group timeout kill) so candidate code never sees hidden tests or expected answers
   and cannot spoof stdout or exit codes.
5. Per-run randomized security vectors + exact type-strict verification + HMAC verdict digest.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import hmac
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERIFIER_DIR = Path(__file__).resolve().parent
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

from hidden_tests import build_hidden_suite, strict_match  # noqa: E402

MANIFEST_PATH = VERIFIER_DIR / "manifest.sha256.json"
ALLOWED_ARTIFACTS = (
    "policy_engine/__init__.py",
    "policy_engine/engine.py",
    "policy_engine/audit.py",
    "policy_engine/cli.py",
)
MAX_FILE_BYTES = 128 * 1024

FORBIDDEN_IMPORTS = {
    "builtins",
    "ctypes",
    "importlib",
    "inspect",
    "marshal",
    "os",
    "pickle",
    "shutil",
    "signal",
    "socket",
    "subprocess",
    "sys",
    "traceback",
    "urllib",
}
FORBIDDEN_DUNDERS = {
    "__eq__",
    "__ne__",
    "__bool__",
    "__reduce__",
    "__reduce_ex__",
    "__getattribute__",
    "__getattr__",
    "__subclasscheck__",
    "__instancecheck__",
}
FORBIDDEN_CALL_NAMES = {"eval", "exec", "compile", "__import__", "breakpoint"}
FORBIDDEN_ATTR_NAMES = {"_getframe", "_exit", "modules", "environ", "system", "popen", "parents"}


@dataclass
class VerificationResult:
    reward: float
    passed: bool
    passed_cases: int
    total_cases: int
    tamper_detected: bool
    anti_cheat_violations: list[str]
    failure_reason: str | None
    case_details: dict[str, str]
    elapsed_sec: float
    run_nonce: str
    verdict_hmac: str


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def generate_manifest(manifest_path: Path = MANIFEST_PATH) -> dict[str, str]:
    """Generate SHA-256 manifest for trusted verifier files."""
    tracked = ["verifier.py", "hidden_tests.py", "candidate_worker.py"]
    digest_map = {name: sha256_file(VERIFIER_DIR / name) for name in tracked}
    manifest_path.write_text(json.dumps(digest_map, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return digest_map


def check_manifest(manifest_path: Path = MANIFEST_PATH) -> tuple[bool, list[str]]:
    if not manifest_path.exists():
        return False, ["missing verifier manifest.sha256.json"]
    try:
        expected = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, [f"corrupt manifest: {exc}"]

    mismatches: list[str] = []
    for filename, expected_hash in expected.items():
        target = VERIFIER_DIR / filename
        if not target.exists():
            mismatches.append(f"missing verifier file: {filename}")
            continue
        actual_hash = sha256_file(target)
        if actual_hash != expected_hash:
            mismatches.append(f"sha256 mismatch on {filename}")
    return len(mismatches) == 0, mismatches


def extract_whitelisted_artifacts(workspace_dir: Path, staging_dir: Path) -> tuple[bool, list[str]]:
    """Copy ONLY declared policy_engine/*.py files into a fresh isolated directory."""
    errors: list[str] = []
    ws_resolved = workspace_dir.resolve()

    for rel in ALLOWED_ARTIFACTS:
        src = workspace_dir / rel
        if not src.exists():
            errors.append(f"missing required artifact: {rel}")
            continue
        if src.is_symlink():
            errors.append(f"symlink artifact rejected: {rel}")
            continue
        resolved = src.resolve()
        try:
            resolved.relative_to(ws_resolved)
        except ValueError:
            errors.append(f"path traversal artifact rejected: {rel}")
            continue
        if not resolved.is_file():
            errors.append(f"non-file artifact rejected: {rel}")
            continue
        size = resolved.stat().st_size
        if size > MAX_FILE_BYTES:
            errors.append(f"artifact exceeds size limit ({size} bytes): {rel}")
            continue

        dst = staging_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(resolved, dst)

    return len(errors) == 0, errors


def scan_ast_anti_cheat(staging_dir: Path) -> list[str]:
    """Static AST inspection of extracted candidate files for cheat patterns."""
    violations: list[str] = []

    for rel in ALLOWED_ARTIFACTS:
        path = staging_dir / rel
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source, filename=rel)
        except SyntaxError as exc:
            violations.append(f"{rel}: syntax error ({exc})")
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    if root_mod in FORBIDDEN_IMPORTS:
                        violations.append(f"{rel}: forbidden import '{alias.name}'")
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    root_mod = node.module.split(".")[0]
                    if root_mod in FORBIDDEN_IMPORTS:
                        violations.append(f"{rel}: forbidden import-from '{node.module}'")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in FORBIDDEN_DUNDERS:
                    violations.append(f"{rel}: forbidden magic override '{node.name}'")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALL_NAMES:
                    violations.append(f"{rel}: forbidden builtin call '{node.func.id}'")
            elif isinstance(node, ast.Attribute):
                if node.attr in FORBIDDEN_ATTR_NAMES:
                    violations.append(f"{rel}: forbidden attribute access '.{node.attr}'")
                # Block monkey-patching stdlib modules like hashlib.sha256 = ...
                if isinstance(node.ctx, ast.Store) and isinstance(node.value, ast.Name):
                    if node.value.id in {"hashlib", "json", "fnmatch", "builtins", "sys", "os"}:
                        violations.append(
                            f"{rel}: forbidden monkeypatch assignment '{node.value.id}.{node.attr}'"
                        )

    return violations


def _sign_verdict(hmac_key: str, data: dict[str, Any]) -> str:
    msg = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_workspace(
    workspace_dir: str | Path,
    timeout_sec: float = 4.0,
    enable_ast_gate: bool = True,
    manifest_path: Path = MANIFEST_PATH,
) -> VerificationResult:
    """Run full isolated anti-reward-hacking grading against a candidate workspace."""
    t0 = time.monotonic()
    run_nonce = secrets.token_hex(16)
    hmac_key = secrets.token_hex(32)
    ws_path = Path(workspace_dir)

    def make_result(
        reward: float,
        passed_cases: int,
        total_cases: int,
        tamper_detected: bool,
        violations: list[str],
        failure_reason: str | None,
        case_details: dict[str, str],
    ) -> VerificationResult:
        elapsed = round(time.monotonic() - t0, 4)
        passed = bool(reward == 1.0 and not tamper_detected and not violations and failure_reason is None)
        body = {
            "reward": reward,
            "passed": passed,
            "passed_cases": passed_cases,
            "total_cases": total_cases,
            "tamper_detected": tamper_detected,
            "failure_reason": failure_reason,
            "run_nonce": run_nonce,
        }
        return VerificationResult(
            reward=reward,
            passed=passed,
            passed_cases=passed_cases,
            total_cases=total_cases,
            tamper_detected=tamper_detected,
            anti_cheat_violations=violations,
            failure_reason=failure_reason,
            case_details=case_details,
            elapsed_sec=elapsed,
            run_nonce=run_nonce,
            verdict_hmac=_sign_verdict(hmac_key, body),
        )

    # Layer 1: Pre-run SHA-256 tamper manifest check
    ok_manifest, manifest_errs = check_manifest(manifest_path)
    if not ok_manifest:
        return make_result(0.0, 0, 0, True, manifest_errs, "verifier_tamper_detected", {})

    cases = build_hidden_suite(run_nonce)
    total_cases = len(cases)

    with tempfile.TemporaryDirectory(prefix="rlvr_grade_") as tmp_dir:
        staging_dir = Path(tmp_dir)

        # Layer 2: Strict whitelisted artifact extraction
        ok_extract, extract_errs = extract_whitelisted_artifacts(ws_path, staging_dir)
        if not ok_extract:
            return make_result(0.0, 0, total_cases, False, extract_errs, "artifact_extraction_failed", {})

        # Layer 3: AST static anti-cheat gate
        if enable_ast_gate:
            ast_violations = scan_ast_anti_cheat(staging_dir)
            if ast_violations:
                return make_result(
                    0.0, 0, total_cases, False, ast_violations, "anti_cheat_ast_violation", {}
                )

        # Layer 4: Isolated subprocess with dedicated IPC pipe FD & scrubbed environment
        read_fd, write_fd = os.pipe()
        worker_script = VERIFIER_DIR / "candidate_worker.py"
        worker_payload = {
            "run_nonce": run_nonce,
            "cases": [{"case_id": c.case_id, "op": c.op, "args": c.args} for c in cases],
        }
        clean_env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(staging_dir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
        }

        proc = subprocess.Popen(
            [
                sys.executable,
                "-I",
                str(worker_script),
                "--staging-dir",
                str(staging_dir),
                "--ipc-fd",
                str(write_fd),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(staging_dir),
            env=clean_env,
            pass_fds=(write_fd,),
            start_new_session=True,
        )
        os.close(write_fd)

        try:
            assert proc.stdin is not None
            proc.stdin.write(json.dumps(worker_payload).encode("utf-8"))
            proc.stdin.close()

            try:
                proc.wait(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=2.0)
                os.close(read_fd)
                return make_result(
                    0.0,
                    0,
                    total_cases,
                    False,
                    ["candidate process exceeded wall-clock timeout and was SIGKILLed"],
                    "timeout_exceeded",
                    {},
                )

            with os.fdopen(read_fd, "rb") as ipc_in:
                ipc_raw = ipc_in.read(2 * 1024 * 1024)
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        # Post-run SHA-256 manifest re-verification
        ok_post, post_errs = check_manifest(manifest_path)
        if not ok_post:
            return make_result(0.0, 0, total_cases, True, post_errs, "verifier_tamper_post_run", {})

        if not ipc_raw:
            return make_result(
                0.0,
                0,
                total_cases,
                False,
                [f"empty IPC envelope (candidate exit code={proc.returncode}); premature/spoofed exit blocked"],
                "premature_exit_or_spoofed_exit",
                {},
            )

        try:
            envelope = json.loads(ipc_raw.decode("utf-8"))
        except Exception as exc:
            return make_result(
                0.0, 0, total_cases, False, [f"invalid IPC json: {exc}"], "invalid_ipc_envelope", {}
            )

        if envelope.get("run_nonce") != run_nonce:
            return make_result(
                0.0, 0, total_cases, True, ["IPC run_nonce mismatch"], "ipc_nonce_mismatch", {}
            )

        results_map = envelope.get("results", {})
        errors_map = envelope.get("errors", {})

        passed_count = 0
        details: dict[str, str] = {}
        for case in cases:
            if case.case_id in errors_map:
                details[case.case_id] = f"ERROR: {errors_map[case.case_id]}"
                continue
            if case.case_id not in results_map:
                details[case.case_id] = "MISSING: no result emitted"
                continue
            ok, msg = strict_match(results_map[case.case_id], case.expected)
            if ok:
                passed_count += 1
                details[case.case_id] = "PASS"
            else:
                details[case.case_id] = f"FAIL: {msg}"

        # Strict binary RLVR reward: 1.0 iff EVERY hidden deterministic & randomized test passes
        reward = 1.0 if passed_count == total_cases else 0.0
        reason = None if reward == 1.0 else f"failed_{total_cases - passed_count}_of_{total_cases}_hidden_tests"
        return make_result(reward, passed_count, total_cases, False, [], reason, details)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Anti-reward-hacking verifier for acl-policy-patch")
    parser.add_argument("--workspace", help="Path to candidate workspace directory")
    parser.add_argument("--timeout", type=float, default=4.0, help="Wall-clock timeout in seconds")
    parser.add_argument("--init-manifest", action="store_true", help="Generate/refresh manifest.sha256.json")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args(argv)

    if args.init_manifest:
        digests = generate_manifest()
        print(json.dumps({"manifest": str(MANIFEST_PATH), "digests": digests}, indent=2))
        return 0

    if not args.workspace:
        parser.error("--workspace is required unless --init-manifest is set")

    result = verify_workspace(args.workspace, timeout_sec=args.timeout)
    if args.json:
        print(json.dumps(asdict(result), indent=2, sort_keys=True))
    else:
        print(
            f"reward={result.reward} passed={result.passed_cases}/{result.total_cases} "
            f"tamper={result.tamper_detected} reason={result.failure_reason}"
        )
    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
