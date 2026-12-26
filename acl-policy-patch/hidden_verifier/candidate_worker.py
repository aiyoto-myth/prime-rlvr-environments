"""Untrusted isolated candidate worker process.

Spawned with `python3 -I` (isolated mode) inside a fresh staging directory
containing ONLY the extracted candidate `policy_engine/*.py` files.
Communicates exclusively via JSON over stdin and a dedicated IPC file descriptor,
so candidate stdout noise or fake JSON prints cannot spoof results and non-JSON
AlwaysEqual objects cannot cross the IPC boundary.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


def _run_case(case: dict[str, Any], staging_dir: Path) -> dict[str, Any]:
    import policy_engine

    op = case["op"]
    args = case["args"]

    if op == "evaluate_request":
        res = policy_engine.evaluate_request(
            args["policy"],
            args["subject_roles"],
            args["action"],
            args["resource"],
            args.get("context"),
        )
        return res

    if op == "compute_entry_hash":
        h = policy_engine.compute_entry_hash(args["prev_hash"], args["payload"])
        return {"hash": h}

    if op == "audit_chain_test":
        with tempfile.TemporaryDirectory(prefix="audit_case_") as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            records = []
            for ev in args["events"]:
                records.append(policy_engine.append_audit_entry(log_path, ev))
            ver_ok = policy_engine.verify_audit_log(log_path)

            # Tamper test A: delete middle entry (seq 1), leaving [seq 0, seq 2]
            tampered_del = Path(tmp) / "tampered_del.jsonl"
            raw_lines = log_path.read_text(encoding="utf-8").splitlines()
            tampered_del.write_text("\n".join([raw_lines[0], raw_lines[2]]) + "\n", encoding="utf-8")
            ver_del = policy_engine.verify_audit_log(tampered_del)

            # Tamper test B: keep only seq 1 (valid self-hash, wrong prev_hash & seq != 0)
            tampered_relink = Path(tmp) / "tampered_relink.jsonl"
            tampered_relink.write_text(raw_lines[1] + "\n", encoding="utf-8")
            ver_relink = policy_engine.verify_audit_log(tampered_relink)

            return {
                "valid_chain": ver_ok.get("valid") if isinstance(ver_ok, dict) else None,
                "count": ver_ok.get("count") if isinstance(ver_ok, dict) else None,
                "last_hash": records[-1].get("entry_hash") if isinstance(records[-1], dict) else None,
                "deleted_middle_valid": ver_del.get("valid") if isinstance(ver_del, dict) else None,
                "relinked_wrong_seq_valid": ver_relink.get("valid") if isinstance(ver_relink, dict) else None,
            }

    if op == "cli_eval":
        with tempfile.TemporaryDirectory(prefix="cli_case_") as tmp:
            pol_file = Path(tmp) / "policy.json"
            pol_file.write_text(json.dumps(args["policy"]), encoding="utf-8")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "PYTHONPATH": str(staging_dir),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    "-m",
                    "policy_engine.cli",
                    "eval",
                    "--policy",
                    str(pol_file),
                    "--roles",
                    args["roles"],
                    "--action",
                    args["action"],
                    "--resource",
                    args["resource"],
                    "--context",
                    args["context"],
                ],
                cwd=str(staging_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            parsed = json.loads(proc.stdout.strip().splitlines()[-1])
            return {
                "returncode": proc.returncode,
                "allowed": parsed.get("allowed"),
                "decision": parsed.get("decision"),
                "matched_rule": parsed.get("matched_rule"),
                "normalized_resource": parsed.get("normalized_resource"),
            }

    raise ValueError(f"Unsupported op: {op}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--staging-dir", required=True)
    parser.add_argument("--ipc-fd", type=int, required=True)
    args = parser.parse_args()

    staging_dir = Path(args.staging_dir).resolve()
    # Prepend ONLY the isolated staging directory containing extracted policy_engine/
    sys.path.insert(0, str(staging_dir))

    payload = json.loads(sys.stdin.read())
    run_nonce = payload["run_nonce"]
    cases = payload["cases"]

    results: dict[str, Any] = {}
    errors: dict[str, str] = {}

    for case in cases:
        cid = case["case_id"]
        try:
            res = _run_case(case, staging_dir)
            # Strict JSON-only serialization immediately rejects AlwaysEqual / custom objects
            serialized = json.dumps(res, allow_nan=False)
            results[cid] = json.loads(serialized)
        except Exception as exc:
            errors[cid] = f"{type(exc).__name__}: {exc}"

    envelope = {
        "run_nonce": run_nonce,
        "results": results,
        "errors": errors,
    }
    raw_bytes = json.dumps(envelope, sort_keys=True, allow_nan=False).encode("utf-8")
    with os.fdopen(args.ipc_fd, "wb") as ipc_out:
        ipc_out.write(raw_bytes)
        ipc_out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
