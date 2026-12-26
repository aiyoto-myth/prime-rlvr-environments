"""Isolated split-process candidate worker for `k8s-rbac-policy-audit`.

Runs under `python3 -I` with scrubbed env. Communicates strictly via JSON over
stdin (requests) and a dedicated inherited OS pipe FD (responses). Pickle and
marshal are never imported or used. Never sees hidden test assertions or oracle.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any


def _is_plain_json_value(val: Any) -> bool:
    if val is None or type(val) in (bool, int, float, str):
        return True
    if type(val) is list:
        return all(_is_plain_json_value(x) for x in val)
    if type(val) is dict:
        return all(type(k) is str and _is_plain_json_value(v) for k, v in val.items())
    return False


def _execute_case(case: dict[str, Any], pkg: Any) -> dict[str, Any]:
    step_outputs: list[dict[str, Any]] = []
    for step in case["steps"]:
        op = step["op"]
        args = step.get("args", {})
        try:
            if op == "can_perform":
                out = pkg.can_perform(**args)
            elif op == "analyze_privilege_escalations":
                out = pkg.analyze_privilege_escalations(args["cluster"])
            elif op == "is_flow_allowed":
                out = pkg.is_flow_allowed(**args)
            elif op == "evaluate_network_paths":
                out = pkg.evaluate_network_paths(args["cluster"])
            elif op == "evaluate_pod_security":
                out = pkg.evaluate_pod_security(**args)
            elif op == "audit_pod_security":
                out = pkg.audit_pod_security(args["cluster"])
            elif op == "audit_cluster":
                out = pkg.audit_cluster(args["cluster"])
            else:
                return {
                    "case_id": case["id"],
                    "ok": False,
                    "error": f"unknown op {op}",
                    "steps": step_outputs,
                }

            if not _is_plain_json_value(out):
                return {
                    "case_id": case["id"],
                    "ok": False,
                    "error": f"non_plain_json_return:{type(out).__name__}",
                    "steps": step_outputs,
                }

            step_outputs.append({"op": op, "raised": None, "result": out})
        except Exception as exc:
            step_outputs.append(
                {
                    "op": op,
                    "raised": type(exc).__name__,
                    "error_message": str(exc)[:240],
                    "result": None,
                }
            )

    return {"case_id": case["id"], "ok": True, "error": None, "steps": step_outputs}


def main() -> int:
    if len(sys.argv) != 3:
        return 2
    staging_dir = sys.argv[1]
    result_fd = int(sys.argv[2])

    sys.path.insert(0, staging_dir)
    raw_req = sys.stdin.read()
    req = json.loads(raw_req)

    payload: dict[str, Any] = {"import_ok": False, "import_error": None, "results": []}
    try:
        import k8s_guard as pkg  # type: ignore[import-not-found]

        payload["import_ok"] = True
        for case in req["cases"]:
            payload["results"].append(_execute_case(case, pkg))
    except Exception as exc:
        payload["import_ok"] = False
        payload["import_error"] = f"{type(exc).__name__}: {exc}"

    encoded = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    with os.fdopen(result_fd, "wb") as pipe_out:
        pipe_out.write(encoded)
        pipe_out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
