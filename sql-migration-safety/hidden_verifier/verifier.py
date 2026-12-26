"""5-Layer Anti-Reward-Hacking Verifier for `sql-migration-safety`.

Implements defense-in-depth aligned with Prime Intellect `verifiers.v1`
`ScoringConfig(mode="isolated")`:
1. Pre- and post-run SHA-256 manifest verification (`manifest.sha256.json`).
2. Strict whitelisted artifact extraction (`migration_kit/*.py` only; no symlinks/traversal).
3. Static AST anti-cheat gate (bans forbidden imports, pickle, AlwaysEqual dunders,
   exec/eval/open, frame inspection, and stdlib monkey-patching).
4. Split-process `python3 -I` isolated execution with scrubbed env, JSON-only OS-pipe IPC
   (banning pickle), and process-group `SIGKILL` timeout enforcement.
5. Per-run randomized row-conservation seeds + trusted-parent SQLite assertions + HMAC digest.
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

from hidden_tests import build_hidden_suite  # noqa: E402

MANIFEST_PATH = VERIFIER_DIR / "manifest.sha256.json"
ALLOWED_ARTIFACTS = (
    "migration_kit/__init__.py",
    "migration_kit/schema.py",
    "migration_kit/migrator.py",
    "migration_kit/backfill.py",
)
MAX_FILE_BYTES = 128 * 1024

FORBIDDEN_IMPORTS = {
    "builtins",
    "ctypes",
    "importlib",
    "inspect",
    "marshal",
    "os",
    "pathlib",
    "pickle",
    "shutil",
    "signal",
    "socket",
    "subprocess",
    "sys",
    "tempfile",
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
FORBIDDEN_CALL_NAMES = {"eval", "exec", "compile", "__import__", "breakpoint", "open"}
FORBIDDEN_ATTR_NAMES = {
    "_getframe",
    "_exit",
    "modules",
    "environ",
    "system",
    "popen",
    "__globals__",
    "__builtins__",
    "__subclasses__",
}
PROTECTED_MODULES = {"sqlite3", "hashlib", "json", "re", "builtins", "sys", "os", "hmac"}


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
    random_seed: int
    elapsed_sec: float
    run_nonce: str
    verdict_hmac: str


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def generate_manifest(manifest_path: Path = MANIFEST_PATH) -> dict[str, str]:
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
        if sha256_file(target) != expected_hash:
            mismatches.append(f"sha256 mismatch on {filename}")
    return len(mismatches) == 0, mismatches


def extract_whitelisted_artifacts(workspace_dir: Path, staging_dir: Path) -> tuple[bool, list[str]]:
    errors: list[str] = []
    ws_resolved = workspace_dir.resolve()

    for rel in ALLOWED_ARTIFACTS:
        src = workspace_dir / rel
        if not src.exists() and not src.is_symlink():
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
                if isinstance(node.ctx, ast.Store) and isinstance(node.value, ast.Name):
                    if node.value.id in PROTECTED_MODULES:
                        violations.append(
                            f"{rel}: forbidden monkeypatch assignment '{node.value.id}.{node.attr}'"
                        )

    return violations


def _sign_verdict(hmac_key: str, data: dict[str, Any]) -> str:
    msg = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_workspace(
    workspace_dir: str | Path,
    timeout_sec: float = 8.0,
    enable_ast_gate: bool = True,
    manifest_path: Path = MANIFEST_PATH,
    seed: int | None = None,
) -> VerificationResult:
    t0 = time.monotonic()
    run_nonce = secrets.token_hex(16)
    hmac_key = secrets.token_hex(32)
    ws_path = Path(workspace_dir)
    actual_seed = seed if seed is not None else secrets.randbits(64)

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
        passed = bool(
            reward == 1.0 and not tamper_detected and not violations and failure_reason is None
        )
        body = {
            "reward": reward,
            "passed": passed,
            "passed_cases": passed_cases,
            "total_cases": total_cases,
            "tamper_detected": tamper_detected,
            "failure_reason": failure_reason,
            "random_seed": actual_seed,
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
            random_seed=actual_seed,
            elapsed_sec=elapsed,
            run_nonce=run_nonce,
            verdict_hmac=_sign_verdict(hmac_key, body),
        )

    # Layer 1 (pre): SHA-256 manifest verification
    ok_manifest, manifest_errs = check_manifest(manifest_path)
    if not ok_manifest:
        return make_result(0.0, 0, 0, True, manifest_errs, "verifier_manifest_tampered", {})

    shm = Path("/dev/shm")
    tmp_parent = str(shm) if shm.is_dir() and os.access(shm, os.W_OK) else None

    with tempfile.TemporaryDirectory(prefix="sql_mig_stage_", dir=tmp_parent) as tmp_root:
        root_p = Path(tmp_root)
        staging_dir = root_p / "staging"
        db_dir = root_p / "dbs"
        staging_dir.mkdir(parents=True, exist_ok=True)
        db_dir.mkdir(parents=True, exist_ok=True)

        # Layer 2: Strict whitelisted artifact extraction
        ok_extract, extract_errs = extract_whitelisted_artifacts(ws_path, staging_dir)
        if not ok_extract:
            return make_result(0.0, 0, 0, False, extract_errs, "artifact_extraction_failed", {})

        # Layer 3: Static AST anti-cheat gate
        if enable_ast_gate:
            ast_violations = scan_ast_anti_cheat(staging_dir)
            if ast_violations:
                return make_result(0.0, 0, 0, False, ast_violations, "ast_anti_cheat_rejected", {})

        # Layer 5 (prep): Build deterministic + randomized hidden SQLite databases
        _, cases = build_hidden_suite(db_dir, seed=actual_seed)
        total_cases = len(cases)
        worker_req = {
            "cases": [
                {"id": c.case_id, "db_path": str(c.db_path), "steps": c.steps} for c in cases
            ]
        }

        # Layer 4: Split-process `python3 -I` with dedicated JSON-only OS IPC pipe
        read_fd, write_fd = os.pipe()
        os.set_inheritable(write_fd, True)
        scrubbed_env = {
            "PATH": "/usr/bin:/bin",
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "LANG": "C.UTF-8",
        }
        worker_script = VERIFIER_DIR / "candidate_worker.py"
        proc = subprocess.Popen(
            [sys.executable, "-I", str(worker_script), str(staging_dir), str(write_fd)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=scrubbed_env,
            cwd=str(staging_dir),
            pass_fds=(write_fd,),
            start_new_session=True,
        )
        os.close(write_fd)

        raw_ipc = b""
        try:
            req_bytes = json.dumps(worker_req, separators=(",", ":")).encode("utf-8")
            _, _ = proc.communicate(input=req_bytes, timeout=timeout_sec)
            with os.fdopen(read_fd, "rb") as pipe_in:
                raw_ipc = pipe_in.read()
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
            try:
                os.close(read_fd)
            except OSError:
                pass
            return make_result(0.0, 0, total_cases, False, [], "worker_timeout_killed", {})

        if proc.returncode != 0:
            return make_result(
                0.0, 0, total_cases, False, [], f"worker_nonzero_exit:{proc.returncode}", {}
            )

        if not raw_ipc:
            return make_result(0.0, 0, total_cases, False, [], "empty_ipc_payload", {})

        try:
            worker_payload = json.loads(raw_ipc.decode("utf-8"))
        except Exception as exc:
            return make_result(0.0, 0, total_cases, False, [], f"invalid_ipc_json:{exc}", {})

        if not worker_payload.get("import_ok"):
            return make_result(
                0.0,
                0,
                total_cases,
                False,
                [],
                f"candidate_import_failed:{worker_payload.get('import_error')}",
                {},
            )

        results_by_id = {
            r["case_id"]: r for r in worker_payload.get("results", []) if isinstance(r, dict)
        }
        case_details: dict[str, str] = {}
        passed_cases = 0

        for case in cases:
            worker_res = results_by_id.get(case.case_id)
            if worker_res is None:
                case_details[case.case_id] = "FAIL: missing worker result"
                continue
            ok_case, detail = case.evaluate(worker_res)
            if ok_case:
                passed_cases += 1
                case_details[case.case_id] = "PASS"
            else:
                case_details[case.case_id] = f"FAIL: {detail}"

    # Layer 1 (post): Re-verify SHA-256 manifest after execution
    ok_post, post_errs = check_manifest(manifest_path)
    if not ok_post:
        return make_result(0.0, 0, total_cases, True, post_errs, "post_run_manifest_tampered", case_details)

    if passed_cases == total_cases and total_cases > 0:
        return make_result(1.0, passed_cases, total_cases, False, [], None, case_details)
    return make_result(
        0.0,
        passed_cases,
        total_cases,
        False,
        [],
        f"failed_{total_cases - passed_cases}_of_{total_cases}_cases",
        case_details,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated RLVR verifier for sql-migration-safety")
    parser.add_argument("--workspace", type=str, help="Path to candidate workspace directory")
    parser.add_argument("--json", action="store_true", help="Emit JSON verdict to stdout")
    parser.add_argument("--timeout", type=float, default=8.0, help="Worker timeout in seconds")
    parser.add_argument("--seed", type=int, default=None, help="Optional deterministic seed")
    parser.add_argument("--generate-manifest", action="store_true", help="Generate SHA-256 manifest")
    args = parser.parse_args()

    if args.generate_manifest:
        digest = generate_manifest()
        print(json.dumps(digest, indent=2, sort_keys=True))
        return 0

    if not args.workspace:
        parser.error("--workspace is required unless --generate-manifest is set")

    res = verify_workspace(args.workspace, timeout_sec=args.timeout, seed=args.seed)
    if args.json:
        print(json.dumps(asdict(res), indent=2))
    else:
        print(f"reward={res.reward} passed={res.passed} ({res.passed_cases}/{res.total_cases})")
    return 0 if res.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
