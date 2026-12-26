"""Isolated split-process candidate worker for `tls-cert-chain-debug`.

Runs under `python3 -I` with scrubbed env. Communicates strictly via JSON over
stdin (requests) and a dedicated inherited OS pipe FD (responses). Pickle and
marshal are never imported or used. Never sees expected verdicts.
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


def main() -> int:
    if len(sys.argv) != 3:
        return 2
    staging_dir = sys.argv[1]
    result_fd = int(sys.argv[2])

    sys.path.insert(0, staging_dir)
    req = json.loads(sys.stdin.read())

    payload: dict[str, Any] = {"import_ok": False, "import_error": None, "results": []}
    try:
        import cert_verifier as cv  # type: ignore[import-not-found]

        payload["import_ok"] = True
        for case in req["cases"]:
            cid = case["id"]
            kind = case["kind"]
            try:
                if kind == "hostname":
                    cert = cv.Certificate.from_dict(case["cert"])
                    ok, err = cv.verify_hostname(cert, case["target"])
                    if type(ok) is not bool or (err is not None and type(err) is not str):
                        payload["results"].append(
                            {"case_id": cid, "ok": False, "error": "non_strict_return_type"}
                        )
                        continue
                    payload["results"].append(
                        {"case_id": cid, "ok": True, "result": {"matched": ok, "error": err}}
                    )
                elif kind == "chain":
                    peer = [cv.Certificate.from_dict(c) for c in case["peer_chain"]]
                    trust = [cv.Certificate.from_dict(c) for c in case["trust_store"]]
                    out = cv.verify_certificate_chain(
                        peer, trust, case["hostname"], int(case["now_ts"])
                    )
                    if type(out) is not dict or not _is_plain_json_value(out):
                        payload["results"].append(
                            {"case_id": cid, "ok": False, "error": "non_plain_json_return"}
                        )
                        continue
                    payload["results"].append({"case_id": cid, "ok": True, "result": out})
                else:
                    payload["results"].append(
                        {"case_id": cid, "ok": False, "error": f"unknown kind {kind}"}
                    )
            except Exception as exc:
                payload["results"].append(
                    {
                        "case_id": cid,
                        "ok": False,
                        "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                    }
                )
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
