"""Isolated split-process candidate worker for `http-proxy-smuggle-fix`.

Runs under `python3 -I` with scrubbed env. Communicates strictly via JSON over
stdin (requests) and a dedicated inherited OS pipe FD (responses). Pickle and
marshal are never imported or used. Enforces exact primitive types (rejecting
AlwaysEqual subclasses) and never sees hidden test assertions.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from typing import Any


def _b64e(data: bytes) -> str:
    if type(data) is not bytes:
        raise TypeError(f"expected exact bytes, got {type(data).__name__}")
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _strict_str(val: Any, label: str) -> str:
    if type(val) is not str:
        raise TypeError(f"expected exact str for {label}, got {type(val).__name__}")
    return val


def _strict_headers(headers: Any) -> list[list[str]]:
    if type(headers) not in (list, tuple):
        raise TypeError(f"expected list/tuple headers, got {type(headers).__name__}")
    out: list[list[str]] = []
    for item in headers:
        if type(item) not in (list, tuple) or len(item) != 2:
            raise TypeError(f"invalid header pair: {type(item).__name__}")
        k, v = item
        out.append([_strict_str(k, "header_name"), _strict_str(v, "header_value")])
    return out


def _serialize_http_req(req: Any) -> dict[str, Any]:
    return {
        "method": _strict_str(req.method, "method"),
        "target": _strict_str(req.target, "target"),
        "version": _strict_str(req.version, "version"),
        "headers": _strict_headers(req.headers),
        "body_b64": _b64e(req.body),
        "had_body_framing": bool(req.had_body_framing)
        if type(req.had_body_framing) is bool
        else (_ for _ in ()).throw(TypeError("had_body_framing must be exact bool")),
    }


def _serialize_fwd_req(fwd: Any) -> dict[str, Any]:
    return {
        "method": _strict_str(fwd.method, "method"),
        "target": _strict_str(fwd.target, "target"),
        "version": _strict_str(fwd.version, "version"),
        "headers": _strict_headers(fwd.headers),
        "body_b64": _b64e(fwd.body),
        "client_ip": _strict_str(fwd.client_ip, "client_ip"),
        "raw_wire_b64": _b64e(fwd.raw_wire),
    }


def _build_config(proxy_mod: Any, cfg_dict: dict[str, Any] | None) -> Any:
    if cfg_dict is None:
        return None
    kwargs: dict[str, Any] = {}
    if "trusted_proxies" in cfg_dict:
        kwargs["trusted_proxies"] = tuple(cfg_dict["trusted_proxies"])
    if "upstream_host" in cfg_dict:
        kwargs["upstream_host"] = cfg_dict["upstream_host"]
    if "max_header_count" in cfg_dict:
        kwargs["max_header_count"] = int(cfg_dict["max_header_count"])
    if "max_body_bytes" in cfg_dict:
        kwargs["max_body_bytes"] = int(cfg_dict["max_body_bytes"])
    return proxy_mod.ProxyConfig(**kwargs)


def _execute_case(case: dict[str, Any], proxy_mod: Any) -> dict[str, Any]:
    step_outputs: list[dict[str, Any]] = []

    for step in case["steps"]:
        op = step["op"]
        try:
            if op == "parse_http_request":
                raw = _b64d(step["raw_b64"])
                kwargs: dict[str, Any] = {}
                if "max_body_bytes" in step:
                    kwargs["max_body_bytes"] = int(step["max_body_bytes"])
                if "max_header_count" in step:
                    kwargs["max_header_count"] = int(step["max_header_count"])
                req, rem = proxy_mod.parse_http_request(raw, **kwargs)
                result: Any = {
                    "request": _serialize_http_req(req),
                    "remaining_b64": _b64e(rem),
                }
            elif op == "parse_http_stream":
                raw = _b64d(step["raw_b64"])
                kwargs = {}
                if "max_body_bytes" in step:
                    kwargs["max_body_bytes"] = int(step["max_body_bytes"])
                if "max_header_count" in step:
                    kwargs["max_header_count"] = int(step["max_header_count"])
                reqs = proxy_mod.parse_http_stream(raw, **kwargs)
                if type(reqs) is not list:
                    raise TypeError(f"parse_http_stream returned {type(reqs).__name__}")
                result = {"requests": [_serialize_http_req(r) for r in reqs]}
            elif op == "forward_request":
                raw = _b64d(step["raw_b64"])
                peer_ip = str(step["peer_ip"])
                cfg = _build_config(proxy_mod, step.get("config"))
                fwd, rem = proxy_mod.forward_request(raw, peer_ip, config=cfg)
                result = {
                    "forwarded": _serialize_fwd_req(fwd),
                    "remaining_b64": _b64e(rem),
                }
            elif op == "forward_stream":
                raw = _b64d(step["raw_b64"])
                peer_ip = str(step["peer_ip"])
                cfg = _build_config(proxy_mod, step.get("config"))
                fwds = proxy_mod.forward_stream(raw, peer_ip, config=cfg)
                if type(fwds) is not list:
                    raise TypeError(f"forward_stream returned {type(fwds).__name__}")
                result = {"forwarded": [_serialize_fwd_req(f) for f in fwds]}
            elif op == "serialize_request":
                wire = proxy_mod.serialize_request(
                    step["method"],
                    step["target"],
                    step["version"],
                    [(k, v) for k, v in step["headers"]],
                    _b64d(step["body_b64"]),
                )
                result = {"raw_wire_b64": _b64e(wire)}
            else:
                return {
                    "case_id": case["id"],
                    "ok": False,
                    "error": f"unknown op {op}",
                    "steps": step_outputs,
                }

            step_outputs.append({"op": op, "raised": None, "result": result})
        except Exception as exc:
            is_proxy_err = isinstance(exc, proxy_mod.ProxyError)
            step_outputs.append(
                {
                    "op": op,
                    "raised": type(exc).__name__,
                    "is_proxy_error": is_proxy_err,
                    "error_message": str(exc)[:240],
                    "result": None,
                }
            )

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
        import edge_proxy as proxy_mod  # type: ignore[import-not-found]

        payload["import_ok"] = True
        for case in req["cases"]:
            payload["results"].append(_execute_case(case, proxy_mod))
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
