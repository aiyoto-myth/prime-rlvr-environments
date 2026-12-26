"""Isolated split-process candidate worker for `sql-migration-safety`.

Runs under `python3 -I` with scrubbed env. Communicates strictly via JSON over
stdin (requests) and a dedicated inherited OS pipe FD (responses). Pickle and
marshal are never imported or used. Never sees hidden test assertions.
"""

from __future__ import annotations

import json
import os
import sqlite3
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


def _execute_case(case: dict[str, Any], kit: Any) -> dict[str, Any]:
    db_path = str(case["db_path"])
    steps = case["steps"]
    step_outputs: list[dict[str, Any]] = []

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        for step in steps:
            op = step["op"]
            kwargs = step.get("kwargs", {})
            try:
                if op == "migrate_v1_to_v2":
                    out = kit.migrate_v1_to_v2(conn)
                elif op == "backfill_v2_data":
                    out = kit.backfill_v2_data(conn, **kwargs)
                elif op == "rollback_v2_to_v1":
                    out = kit.rollback_v2_to_v1(conn)
                elif op == "ensure_v2_indexes":
                    out = kit.ensure_v2_indexes(conn)
                elif op == "get_schema_version":
                    out = kit.get_schema_version(conn)
                elif op == "pragma_fk":
                    out = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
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
                fk_state = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
                step_outputs.append(
                    {
                        "op": op,
                        "raised": None,
                        "result": out,
                        "fk_after": fk_state,
                    }
                )
            except Exception as exc:
                fk_state = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
                step_outputs.append(
                    {
                        "op": op,
                        "raised": type(exc).__name__,
                        "error_message": str(exc)[:240],
                        "result": None,
                        "fk_after": fk_state,
                    }
                )
    finally:
        conn.close()

    return {
        "case_id": case["id"],
        "ok": True,
        "error": None,
        "steps": step_outputs,
    }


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
        import migration_kit as kit  # type: ignore[import-not-found]

        payload["import_ok"] = True
        for case in req["cases"]:
            payload["results"].append(_execute_case(case, kit))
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
