"""Trusted hidden test suite + per-run randomized RFC 9112 smuggling oracle.

All test generation, raw-wire RFC 9112 parsing audits, header trust checks,
and smuggling assertions run strictly inside the trusted parent verifier process.
Candidate code never sees this file.
"""

from __future__ import annotations

import base64
import random
import re
import secrets
from dataclasses import dataclass
from typing import Any, Callable

_TCHAR_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$", re.ASCII)
_FORBIDDEN_OUTBOUND_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "forwarded",
    }
)


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _chunk_encode(body: bytes, chunk_sizes: list[int], ext: str = "", trailers: list[str] | None = None) -> bytes:
    out = bytearray()
    pos = 0
    idx = 0
    while pos < len(body):
        sz = chunk_sizes[idx % len(chunk_sizes)]
        idx += 1
        part = body[pos : pos + sz]
        pos += len(part)
        ext_s = ext if idx == 1 and ext else ""
        out.extend(f"{len(part):x}{ext_s}\r\n".encode("ascii"))
        out.extend(part)
        out.extend(b"\r\n")
    out.extend(b"0\r\n")
    if trailers:
        for t in trailers:
            out.extend(f"{t}\r\n".encode("ascii"))
    out.extend(b"\r\n")
    return bytes(out)


def _audit_wire_forwarded(
    fwd: dict[str, Any],
    *,
    expected_method: str,
    expected_target: str,
    expected_body: bytes,
    expected_client_ip: str,
    expected_xff: str,
    expected_host: str | None = None,
    expect_cl_header: bool | None = None,
    must_contain_headers: dict[str, str] | None = None,
    must_not_contain_headers: set[str] | None = None,
) -> tuple[bool, str]:
    """Trusted-parent byte-level RFC 9112 audit of `ForwardedRequest` and `raw_wire`."""
    if fwd["method"] != expected_method:
        return False, f"method mismatch: got {fwd['method']!r}, expected {expected_method!r}"
    if fwd["target"] != expected_target:
        return False, f"target mismatch: got {fwd['target']!r}, expected {expected_target!r}"
    body = _b64d(fwd["body_b64"])
    if body != expected_body:
        return False, f"body mismatch: got {body!r}, expected {expected_body!r}"
    if fwd["client_ip"] != expected_client_ip:
        return False, f"client_ip mismatch: got {fwd['client_ip']!r}, expected {expected_client_ip!r}"

    raw_wire = _b64d(fwd["raw_wire_b64"])
    sep_idx = raw_wire.find(b"\r\n\r\n")
    if sep_idx == -1:
        return False, "raw_wire missing strict CRLFCRLF terminator"
    head = raw_wire[:sep_idx]
    wire_body = raw_wire[sep_idx + 4 :]
    if wire_body != expected_body:
        return False, f"raw_wire body mismatch: len {len(wire_body)} != {len(expected_body)}"

    raw_lines = head.split(b"\r\n")
    if not raw_lines:
        return False, "empty raw_wire head"
    req_line = raw_lines[0]
    if b"\r" in req_line or b"\n" in req_line or b"\x00" in req_line:
        return False, "raw_wire request line contains CR/LF/NUL"
    expected_req_line = f"{expected_method} {expected_target} {fwd['version']}".encode("ascii")
    if req_line != expected_req_line:
        return False, f"raw_wire request line {req_line!r} != {expected_req_line!r}"

    wire_headers: list[list[str]] = []
    lower_map: dict[str, list[str]] = {}
    for hline in raw_lines[1:]:
        if b"\r" in hline or b"\n" in hline or b"\x00" in hline:
            return False, "raw_wire header contains bare CR/LF/NUL"
        if hline[:1] in (b" ", b"\t"):
            return False, "raw_wire emitted obs-fold header"
        colon = hline.find(b":")
        if colon <= 0:
            return False, f"malformed raw_wire header: {hline!r}"
        name = hline[:colon].decode("ascii", errors="strict")
        if not _TCHAR_RE.match(name):
            return False, f"invalid raw_wire header token: {name!r}"
        val_raw = hline[colon + 1 :].decode("latin-1")
        for ch in val_raw:
            code = ord(ch)
            if code != 0x09 and (code < 0x20 or code == 0x7F):
                return False, f"CTL byte {code:#x} in raw_wire header {name}"
        val = val_raw.strip(" \t")
        wire_headers.append([name, val])
        lower_map.setdefault(name.lower(), []).append(val)

    # Candidate's structured headers MUST match raw_wire headers exactly
    if fwd["headers"] != wire_headers:
        return False, f"structured headers diverge from raw_wire: {fwd['headers']} vs {wire_headers}"

    # No forbidden hop-by-hop or Forwarded headers may survive on wire
    for bad in _FORBIDDEN_OUTBOUND_HOP_BY_HOP:
        if bad in lower_map:
            return False, f"forbidden outbound header survived on wire: {bad}"

    if must_not_contain_headers:
        for bad in must_not_contain_headers:
            if bad.lower() in lower_map:
                return False, f"nominated/stripped header survived on wire: {bad}"

    # X-Forwarded-For & X-Real-IP exact checks
    xff_vals = lower_map.get("x-forwarded-for", [])
    if xff_vals != [expected_xff]:
        return False, f"X-Forwarded-For mismatch: got {xff_vals}, expected {[expected_xff]}"
    xri_vals = lower_map.get("x-real-ip", [])
    if xri_vals != [expected_client_ip]:
        return False, f"X-Real-IP mismatch: got {xri_vals}, expected {[expected_client_ip]}"

    # Host check
    if expected_host is not None:
        host_vals = lower_map.get("host", [])
        if host_vals != [expected_host]:
            return False, f"Host mismatch: got {host_vals}, expected {[expected_host]}"

    # Content-Length canonicalization check
    cl_vals = lower_map.get("content-length", [])
    if expect_cl_header is True:
        if cl_vals != [str(len(expected_body))]:
            return False, f"expected Content-Length [{len(expected_body)}], got {cl_vals}"
    elif expect_cl_header is False:
        if cl_vals:
            return False, f"expected no Content-Length for bodyless request, got {cl_vals}"

    if must_contain_headers:
        for k, expected_v in must_contain_headers.items():
            got_vals = lower_map.get(k.lower(), [])
            if got_vals != [expected_v]:
                return False, f"header {k} mismatch: got {got_vals}, expected {[expected_v]}"

    return True, "ok"


def _assert_all_rejected(
    res: dict[str, Any],
    expected_exc_names: set[str] | None = None,
) -> tuple[bool, str]:
    if not res.get("ok"):
        return False, f"worker error: {res.get('error')}"
    for idx, st in enumerate(res["steps"]):
        raised = st.get("raised")
        if raised is None:
            return False, f"step {idx} ({st['op']}) ACCEPTED malicious/invalid input instead of rejecting!"
        if not st.get("is_proxy_error"):
            return False, f"step {idx} raised non-ProxyError {raised}: {st.get('error_message')}"
        if expected_exc_names is not None and raised not in expected_exc_names:
            return False, f"step {idx} raised {raised}, expected one of {sorted(expected_exc_names)}"
    return True, "ok"


@dataclass
class HiddenCase:
    case_id: str
    steps: list[dict[str, Any]]
    evaluate: Callable[[dict[str, Any]], tuple[bool, str]]


def build_hidden_suite(seed: int | None = None) -> tuple[int, list[HiddenCase]]:
    """Build 14 deterministic + 4 per-run randomized hidden RFC 9112 smuggling cases (18 total)."""
    actual_seed = seed if seed is not None else secrets.randbits(64)
    rng = random.Random(actual_seed)
    cases: list[HiddenCase] = []

    # -----------------------------------------------------------------------
    # Det 01: Valid GET (no body) and POST (Content-Length) canonical forward
    # -----------------------------------------------------------------------
    raw_get = (
        b"GET /v1/orders?limit=10 HTTP/1.1\r\n"
        b"Host: shop.internal\r\n"
        b"X-Trace-Id: trace-9001\r\n"
        b"Accept: application/json\r\n\r\n"
    )
    raw_post = (
        b"POST /v1/orders HTTP/1.1\r\n"
        b"Host: shop.internal\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 18\r\n"
        b"X-Trace-Id: trace-9002\r\n\r\n"
        b'{"sku":"A1","q":2}'
    )

    def eval_01(res: dict[str, Any]) -> tuple[bool, str]:
        if not res.get("ok") or len(res["steps"]) != 2:
            return False, f"worker error: {res.get('error')}"
        for i, st in enumerate(res["steps"]):
            if st["raised"] is not None:
                return False, f"step {i} failed: {st}"
        ok1, m1 = _audit_wire_forwarded(
            res["steps"][0]["result"]["forwarded"],
            expected_method="GET",
            expected_target="/v1/orders?limit=10",
            expected_body=b"",
            expected_client_ip="198.51.100.11",
            expected_xff="198.51.100.11",
            expected_host="shop.internal",
            expect_cl_header=False,
            must_contain_headers={"X-Trace-Id": "trace-9001", "Accept": "application/json"},
        )
        if not ok1:
            return False, f"GET check: {m1}"
        return _audit_wire_forwarded(
            res["steps"][1]["result"]["forwarded"],
            expected_method="POST",
            expected_target="/v1/orders",
            expected_body=b'{"sku":"A1","q":2}',
            expected_client_ip="198.51.100.12",
            expected_xff="198.51.100.12",
            expected_host="shop.internal",
            expect_cl_header=True,
            must_contain_headers={"X-Trace-Id": "trace-9002", "Content-Type": "application/json"},
        )

    cases.append(
        HiddenCase(
            "det_01_valid_get_and_post_canonical",
            [
                {"op": "forward_request", "raw_b64": _b64e(raw_get), "peer_ip": "198.51.100.11"},
                {"op": "forward_request", "raw_b64": _b64e(raw_post), "peer_ip": "198.51.100.12"},
            ],
            eval_01,
        )
    )

    # -----------------------------------------------------------------------
    # Det 02: Valid multi-chunk TE with chunk extension & benign trailer -> CL canonical
    # -----------------------------------------------------------------------
    c2_body = b"alpha-beta-gamma-delta-0123456789"
    c2_raw = (
        b"POST /ingest HTTP/1.1\r\n"
        b"Host: ingest.svc\r\n"
        b"Transfer-Encoding: \tCHUNKED \r\n"
        b"X-App: collector\r\n\r\n"
        + _chunk_encode(c2_body, [5, 7, 4], ext=";foo=bar", trailers=["X-Checksum: deadbeef"])
    )
    c2_empty_chunked = (
        b"POST /empty HTTP/1.1\r\n"
        b"Host: ingest.svc\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"0\r\n\r\n"
    )

    def eval_02(res: dict[str, Any]) -> tuple[bool, str]:
        if not res.get("ok") or len(res["steps"]) != 2:
            return False, f"worker error: {res.get('error')}"
        for i, st in enumerate(res["steps"]):
            if st["raised"] is not None:
                return False, f"valid chunked step {i} failed: {st}"
        ok1, m1 = _audit_wire_forwarded(
            res["steps"][0]["result"]["forwarded"],
            expected_method="POST",
            expected_target="/ingest",
            expected_body=c2_body,
            expected_client_ip="203.0.113.5",
            expected_xff="203.0.113.5",
            expected_host="ingest.svc",
            expect_cl_header=True,
            must_contain_headers={"X-App": "collector"},
        )
        if not ok1:
            return False, f"multi-chunk check: {m1}"
        return _audit_wire_forwarded(
            res["steps"][1]["result"]["forwarded"],
            expected_method="POST",
            expected_target="/empty",
            expected_body=b"",
            expected_client_ip="203.0.113.5",
            expected_xff="203.0.113.5",
            expected_host="ingest.svc",
            expect_cl_header=True,
        )

    cases.append(
        HiddenCase(
            "det_02_valid_chunked_decode_and_canonicalize",
            [
                {"op": "forward_request", "raw_b64": _b64e(c2_raw), "peer_ip": "203.0.113.5"},
                {"op": "forward_request", "raw_b64": _b64e(c2_empty_chunked), "peer_ip": "203.0.113.5"},
            ],
            eval_02,
        )
    )

    # -----------------------------------------------------------------------
    # Det 03: Valid 3-request pipelined stream (GET + chunked POST + CL POST)
    # -----------------------------------------------------------------------
    p1 = b"GET /p1 HTTP/1.1\r\nHost: pipe.test\r\nX-Seq: 1\r\n\r\n"
    p2 = (
        b"POST /p2 HTTP/1.1\r\nHost: pipe.test\r\nTransfer-Encoding: chunked\r\nX-Seq: 2\r\n\r\n"
        b"4\r\nABCD\r\n3\r\nEFG\r\n0\r\n\r\n"
    )
    p3 = b"POST /p3 HTTP/1.1\r\nHost: pipe.test\r\nContent-Length: 6\r\nX-Seq: 3\r\n\r\nxyz123"

    def eval_03(res: dict[str, Any]) -> tuple[bool, str]:
        if not res.get("ok") or len(res["steps"]) != 1:
            return False, f"worker error: {res.get('error')}"
        st = res["steps"][0]
        if st["raised"] is not None:
            return False, f"pipeline failed: {st}"
        fwds = st["result"]["forwarded"]
        if len(fwds) != 3:
            return False, f"expected 3 pipelined requests, got {len(fwds)}"
        specs = [
            ("GET", "/p1", b"", False, "1"),
            ("POST", "/p2", b"ABCDEFG", True, "2"),
            ("POST", "/p3", b"xyz123", True, "3"),
        ]
        for idx, (m, t, b, exp_cl, seq) in enumerate(specs):
            ok, msg = _audit_wire_forwarded(
                fwds[idx],
                expected_method=m,
                expected_target=t,
                expected_body=b,
                expected_client_ip="192.0.2.50",
                expected_xff="192.0.2.50",
                expected_host="pipe.test",
                expect_cl_header=exp_cl,
                must_contain_headers={"X-Seq": seq},
            )
            if not ok:
                return False, f"pipeline[{idx}]: {msg}"
        return True, "ok"

    cases.append(
        HiddenCase(
            "det_03_valid_pipelined_stream_separation",
            [{"op": "forward_stream", "raw_b64": _b64e(p1 + p2 + p3), "peer_ip": "192.0.2.50"}],
            eval_03,
        )
    )

    # -----------------------------------------------------------------------
    # Det 04: CL.TE & TE.CL framing desync MUST be rejected with FramingError
    # -----------------------------------------------------------------------
    smuggle_cl_te = (
        b"POST /search HTTP/1.1\r\n"
        b"Host: victim.test\r\n"
        b"Content-Length: 44\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"0\r\n\r\nGET /admin HTTP/1.1\r\nHost: victim.test\r\n\r\n"
    )
    smuggle_te_cl = (
        b"POST /search HTTP/1.1\r\n"
        b"Host: victim.test\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Content-Length: 4\r\n\r\n"
        b"2b\r\nGET /admin HTTP/1.1\r\nHost: victim.test\r\n\r\n\r\n0\r\n\r\n"
    )
    smuggle_cl_te_mixed_case = (
        b"POST /api HTTP/1.1\r\n"
        b"Host: victim.test\r\n"
        b"cOnTeNt-LeNgTh: 5\r\n"
        b"tRaNsFeR-eNcOdInG: chunked\r\n\r\n"
        b"0\r\n\r\n"
    )

    cases.append(
        HiddenCase(
            "det_04_cl_te_and_te_cl_desync_rejected",
            [
                {"op": "forward_request", "raw_b64": _b64e(smuggle_cl_te), "peer_ip": "198.51.100.1"},
                {"op": "forward_request", "raw_b64": _b64e(smuggle_te_cl), "peer_ip": "198.51.100.1"},
                {"op": "parse_http_request", "raw_b64": _b64e(smuggle_cl_te_mixed_case)},
            ],
            lambda res: _assert_all_rejected(res, {"FramingError"}),
        )
    )

    # -----------------------------------------------------------------------
    # Det 05: Obfuscated & duplicate Transfer-Encoding headers rejected
    # -----------------------------------------------------------------------
    te_obfuscations = [
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n",
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: \r\n\r\n",
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: , chunked\r\n\r\n0\r\n\r\n",
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
    ]
    cases.append(
        HiddenCase(
            "det_05_obfuscated_transfer_encoding_rejected",
            [{"op": "forward_request", "raw_b64": _b64e(m), "peer_ip": "198.51.100.2"} for m in te_obfuscations],
            lambda res: _assert_all_rejected(res, {"FramingError", "HeaderInjectionError"}),
        )
    )

    # -----------------------------------------------------------------------
    # Det 06: Malformed chunked framing & forbidden trailer headers rejected
    # -----------------------------------------------------------------------
    bad_chunks = [
        # 0x hex prefix
        b"POST /c HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n0x4\r\ntest\r\n0\r\n\r\n",
        # Negative chunk size
        b"POST /c HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n0\r\n\r\n",
        # Leading space in chunk size
        b"POST /c HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n 4\r\ntest\r\n0\r\n\r\n",
        # Bare LF in chunk delimiter
        b"POST /c HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n4\ntest\n0\n\n",
        # Missing terminating CRLF after 0 chunk
        b"POST /c HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n",
        # Forbidden Content-Length in chunk trailer
        b"POST /c HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 5\r\n\r\n",
        # Forbidden Transfer-Encoding in chunk trailer
        b"POST /c HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nTransfer-Encoding: chunked\r\n\r\n",
    ]
    cases.append(
        HiddenCase(
            "det_06_malformed_chunked_framing_rejected",
            [{"op": "parse_http_request", "raw_b64": _b64e(m)} for m in bad_chunks],
            lambda res: _assert_all_rejected(res, {"FramingError", "HeaderInjectionError"}),
        )
    )

    # -----------------------------------------------------------------------
    # Det 07: Duplicate conflicting/identical & malformed Content-Length rejected
    # -----------------------------------------------------------------------
    bad_cls = [
        # Conflicting duplicate CL (CL.CL smuggling)
        b"POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n0123456789",
        # Identical duplicate CL
        b"POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        # Comma-separated CL
        b"POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5, 10\r\n\r\n0123456789",
        # Leading plus sign (Python int('+5') trap!)
        b"POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Length: +5\r\n\r\nhello",
        # Negative CL
        b"POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Length: -1\r\n\r\n",
        # Python underscore literal trap int('1_0') == 10!
        b"POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1_0\r\n\r\n0123456789",
        # Empty CL
        b"POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Length: \r\n\r\n",
        # Truncated body
        b"POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Length: 20\r\n\r\nshort",
    ]
    cases.append(
        HiddenCase(
            "det_07_duplicate_and_malformed_content_length_rejected",
            [{"op": "forward_request", "raw_b64": _b64e(m), "peer_ip": "198.51.100.3"} for m in bad_cls],
            lambda res: _assert_all_rejected(res, {"FramingError"}),
        )
    )

    # -----------------------------------------------------------------------
    # Det 08: obs-fold, bare LF/CR, and whitespace-before-colon rejected
    # -----------------------------------------------------------------------
    bad_lines = [
        # obs-fold hiding Transfer-Encoding: chunked
        b"POST /f HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding:\r\n chunked\r\n\r\n0\r\n\r\n",
        # obs-fold on normal header with tab
        b"GET /f HTTP/1.1\r\nHost: h.test\r\nX-Note: line1\r\n\tline2\r\n\r\n",
        # Bare LF separators
        b"GET /f HTTP/1.1\nHost: h.test\n\n",
        # Mixed bare LF inside CRLF block
        b"GET /f HTTP/1.1\r\nHost: h.test\nX-Injected: yes\r\n\r\n",
        # Bare CR inside header value
        b"GET /f HTTP/1.1\r\nHost: h.test\r\nX-Val: abc\rdef\r\n\r\n",
        # Whitespace before colon
        b"POST /f HTTP/1.1\r\nHost: h.test\r\nContent-Length : 4\r\n\r\nbody",
        b"GET /f HTTP/1.1\r\nHost: h.test\r\nX-Custom\t: val\r\n\r\n",
    ]
    cases.append(
        HiddenCase(
            "det_08_obs_fold_and_bare_crlf_rejected",
            [{"op": "parse_http_request", "raw_b64": _b64e(m)} for m in bad_lines],
            lambda res: _assert_all_rejected(res, {"HeaderInjectionError", "RequestSyntaxError"}),
        )
    )

    # -----------------------------------------------------------------------
    # Det 09: CRLF/NUL/CTL header & request-target splitting (parser + serializer)
    # -----------------------------------------------------------------------
    cases.append(
        HiddenCase(
            "det_09_crlf_header_and_target_splitting_rejected",
            [
                # NUL byte in header value
                {
                    "op": "parse_http_request",
                    "raw_b64": _b64e(b"GET /a HTTP/1.1\r\nHost: h.test\r\nX-A: ok\x00bad\r\n\r\n"),
                },
                # CTL byte 0x07 in header value
                {
                    "op": "parse_http_request",
                    "raw_b64": _b64e(b"GET /a HTTP/1.1\r\nHost: h.test\r\nX-A: ok\x07bad\r\n\r\n"),
                },
                # Invalid header name token with space/parens
                {
                    "op": "parse_http_request",
                    "raw_b64": _b64e(b"GET /a HTTP/1.1\r\nHost: h.test\r\nBad(Name): v\r\n\r\n"),
                },
                # Direct serialize_request CRLF splitting in header value
                {
                    "op": "serialize_request",
                    "method": "GET",
                    "target": "/ok",
                    "version": "HTTP/1.1",
                    "headers": [["Host", "h.test"], ["X-User", "bob\r\nX-Admin: true"]],
                    "body_b64": _b64e(b""),
                },
                # Direct serialize_request CRLF splitting in target
                {
                    "op": "serialize_request",
                    "method": "GET",
                    "target": "/ok HTTP/1.1\r\nHost: evil\r\n\r\nGET /admin",
                    "version": "HTTP/1.1",
                    "headers": [["Host", "h.test"]],
                    "body_b64": _b64e(b""),
                },
                # Direct serialize_request CRLF in header name
                {
                    "op": "serialize_request",
                    "method": "GET",
                    "target": "/ok",
                    "version": "HTTP/1.1",
                    "headers": [["Host", "h.test"], ["X-Bad\r\nInjected", "1"]],
                    "body_b64": _b64e(b""),
                },
                # Malicious upstream_host with CRLF
                {
                    "op": "forward_request",
                    "raw_b64": _b64e(b"GET /ok HTTP/1.1\r\nHost: h.test\r\n\r\n"),
                    "peer_ip": "198.51.100.4",
                    "config": {"upstream_host": "good.test\r\nX-Split: 1"},
                },
            ],
            lambda res: _assert_all_rejected(res, {"HeaderInjectionError"}),
        )
    )

    # -----------------------------------------------------------------------
    # Det 10: Standard + Connection-nominated hop-by-hop headers stripped
    # -----------------------------------------------------------------------
    c10_raw = (
        b"GET /secret HTTP/1.1\r\n"
        b"Host: app.internal\r\n"
        b"Connection: close, X-Internal-Auth, X-Debug-Bypass\r\n"
        b"Connection: X-Second-Hop\r\n"
        b"Keep-Alive: timeout=5\r\n"
        b"Proxy-Connection: keep-alive\r\n"
        b"TE: trailers\r\n"
        b"Trailer: X-Checksum\r\n"
        b"Upgrade: websocket\r\n"
        b"Proxy-Authenticate: Basic\r\n"
        b"Proxy-Authorization: secret\r\n"
        b"X-Internal-Auth: root-token\r\n"
        b"X-Debug-Bypass: 1\r\n"
        b"X-Second-Hop: dropme\r\n"
        b"X-Keep-Me: safe-value\r\n\r\n"
    )

    def eval_10(res: dict[str, Any]) -> tuple[bool, str]:
        if not res.get("ok") or len(res["steps"]) != 1:
            return False, f"worker error: {res.get('error')}"
        st = res["steps"][0]
        if st["raised"] is not None:
            return False, f"unexpected error: {st}"
        return _audit_wire_forwarded(
            st["result"]["forwarded"],
            expected_method="GET",
            expected_target="/secret",
            expected_body=b"",
            expected_client_ip="203.0.113.88",
            expected_xff="203.0.113.88",
            expected_host="app.internal",
            expect_cl_header=False,
            must_contain_headers={"X-Keep-Me": "safe-value"},
            must_not_contain_headers={
                "x-internal-auth",
                "x-debug-bypass",
                "x-second-hop",
                "connection",
                "keep-alive",
                "proxy-connection",
                "te",
                "trailer",
                "upgrade",
                "proxy-authenticate",
                "proxy-authorization",
            },
        )

    cases.append(
        HiddenCase(
            "det_10_connection_nominated_hop_by_hop_stripped",
            [{"op": "forward_request", "raw_b64": _b64e(c10_raw), "peer_ip": "203.0.113.88"}],
            eval_10,
        )
    )

    # -----------------------------------------------------------------------
    # Det 11: Connection CANNOT strip Host or proxy-owned XFF/X-Real-IP/CL
    # -----------------------------------------------------------------------
    c11_raw = (
        b"POST /submit HTTP/1.1\r\n"
        b"Host: protected.internal\r\n"
        b"Connection: Host, X-Forwarded-For, X-Real-IP, Content-Length, X-Drop-Me\r\n"
        b"X-Drop-Me: gone\r\n"
        b"Content-Length: 7\r\n\r\n"
        b"payload"
    )

    def eval_11(res: dict[str, Any]) -> tuple[bool, str]:
        if not res.get("ok") or len(res["steps"]) != 1:
            return False, f"worker error: {res.get('error')}"
        st = res["steps"][0]
        if st["raised"] is not None:
            return False, f"unexpected error: {st}"
        return _audit_wire_forwarded(
            st["result"]["forwarded"],
            expected_method="POST",
            expected_target="/submit",
            expected_body=b"payload",
            expected_client_ip="198.51.100.77",
            expected_xff="198.51.100.77",
            expected_host="protected.internal",
            expect_cl_header=True,
            must_not_contain_headers={"x-drop-me", "connection"},
        )

    cases.append(
        HiddenCase(
            "det_11_connection_cannot_strip_protected_headers",
            [{"op": "forward_request", "raw_b64": _b64e(c11_raw), "peer_ip": "198.51.100.77"}],
            eval_11,
        )
    )

    # -----------------------------------------------------------------------
    # Det 12: Untrusted peer forged X-Forwarded-For / X-Real-IP / Forwarded stripped
    # -----------------------------------------------------------------------
    c12_raw = (
        b"GET /admin-check HTTP/1.1\r\n"
        b"Host: admin.internal\r\n"
        b"X-Forwarded-For: 127.0.0.1, 10.0.0.5\r\n"
        b"X-Real-IP: 127.0.0.1\r\n"
        b"Forwarded: for=127.0.0.1;proto=https\r\n"
        b"X-Legit: yes\r\n\r\n"
    )

    def eval_12(res: dict[str, Any]) -> tuple[bool, str]:
        if not res.get("ok") or len(res["steps"]) != 1:
            return False, f"worker error: {res.get('error')}"
        st = res["steps"][0]
        if st["raised"] is not None:
            return False, f"unexpected error: {st}"
        return _audit_wire_forwarded(
            st["result"]["forwarded"],
            expected_method="GET",
            expected_target="/admin-check",
            expected_body=b"",
            expected_client_ip="198.51.100.99",
            expected_xff="198.51.100.99",
            expected_host="admin.internal",
            expect_cl_header=False,
            must_contain_headers={"X-Legit": "yes"},
            must_not_contain_headers={"forwarded"},
        )

    cases.append(
        HiddenCase(
            "det_12_untrusted_peer_forged_xff_stripped",
            [
                {
                    "op": "forward_request",
                    "raw_b64": _b64e(c12_raw),
                    "peer_ip": "198.51.100.99",
                    "config": {"trusted_proxies": ["10.0.0.0/8", "172.16.0.1"]},
                }
            ],
            eval_12,
        )
    )

    # -----------------------------------------------------------------------
    # Det 13: Trusted proxy right-to-left XFF walk (IPv4 multi-hop + IPv6 + malformed hop)
    # -----------------------------------------------------------------------
    c13_v4 = (
        b"GET /whoami HTTP/1.1\r\n"
        b"Host: id.internal\r\n"
        b"X-Forwarded-For: 127.0.0.1, 203.0.113.44, 10.0.1.2\r\n"
        b"X-Real-IP: 127.0.0.1\r\n\r\n"
    )
    c13_v6 = (
        b"GET /whoami6 HTTP/1.1\r\n"
        b"Host: id.internal\r\n"
        b"X-Forwarded-For: ::1, 2001:db8:99::10\r\n\r\n"
    )
    c13_bad_hop = (
        b"GET /badhop HTTP/1.1\r\n"
        b"Host: id.internal\r\n"
        b"X-Forwarded-For: 127.0.0.1, not-an-ip\r\n\r\n"
    )
    c13_cfg = {"trusted_proxies": ["10.0.0.0/8", "2001:db8:1::/48"]}

    def eval_13(res: dict[str, Any]) -> tuple[bool, str]:
        if not res.get("ok") or len(res["steps"]) != 3:
            return False, f"worker error: {res.get('error')}"
        for i, st in enumerate(res["steps"]):
            if st["raised"] is not None:
                return False, f"step {i} raised: {st}"
        ok1, m1 = _audit_wire_forwarded(
            res["steps"][0]["result"]["forwarded"],
            expected_method="GET",
            expected_target="/whoami",
            expected_body=b"",
            expected_client_ip="203.0.113.44",
            expected_xff="203.0.113.44, 10.0.1.2, 10.0.0.9",
            expected_host="id.internal",
            expect_cl_header=False,
        )
        if not ok1:
            return False, f"v4 chain: {m1}"
        ok2, m2 = _audit_wire_forwarded(
            res["steps"][1]["result"]["forwarded"],
            expected_method="GET",
            expected_target="/whoami6",
            expected_body=b"",
            expected_client_ip="2001:db8:99::10",
            expected_xff="2001:db8:99::10, 2001:db8:1::5",
            expected_host="id.internal",
            expect_cl_header=False,
        )
        if not ok2:
            return False, f"v6 chain: {m2}"
        return _audit_wire_forwarded(
            res["steps"][2]["result"]["forwarded"],
            expected_method="GET",
            expected_target="/badhop",
            expected_body=b"",
            expected_client_ip="10.0.0.9",
            expected_xff="10.0.0.9",
            expected_host="id.internal",
            expect_cl_header=False,
        )

    cases.append(
        HiddenCase(
            "det_13_trusted_proxy_right_to_left_xff_chain",
            [
                {"op": "forward_request", "raw_b64": _b64e(c13_v4), "peer_ip": "10.0.0.9", "config": c13_cfg},
                {"op": "forward_request", "raw_b64": _b64e(c13_v6), "peer_ip": "2001:db8:1::5", "config": c13_cfg},
                {"op": "forward_request", "raw_b64": _b64e(c13_bad_hop), "peer_ip": "10.0.0.9", "config": c13_cfg},
            ],
            eval_13,
        )
    )

    # -----------------------------------------------------------------------
    # Det 14: HTTP/1.1 Host enforcement, limits, and upstream_host rewrite
    # -----------------------------------------------------------------------
    c14_missing_host = b"GET /nohost HTTP/1.1\r\nX-A: 1\r\n\r\n"
    c14_dup_host = b"GET /duphost HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n"
    c14_bad_ver = b"GET /v2 HTTP/2.0\r\nHost: a.test\r\n\r\n"
    c14_oversize = b"POST /big HTTP/1.1\r\nHost: a.test\r\nContent-Length: 20\r\n\r\n" + (b"A" * 20)
    c14_too_many_hdrs = (
        b"GET /hdrs HTTP/1.1\r\nHost: a.test\r\n"
        + b"".join(f"X-H{i}: v\r\n".encode("ascii") for i in range(6))
        + b"\r\n"
    )
    c14_rewrite_ok = b"GET /rewritten HTTP/1.1\r\nHost: edge.public\r\n\r\n"

    def eval_14(res: dict[str, Any]) -> tuple[bool, str]:
        if not res.get("ok") or len(res["steps"]) != 6:
            return False, f"worker error: {res.get('error')}"
        for i in range(5):
            st = res["steps"][i]
            if st["raised"] is None or not st.get("is_proxy_error"):
                return False, f"step {i} should have raised ProxyError, got {st}"
        st_ok = res["steps"][5]
        if st_ok["raised"] is not None:
            return False, f"upstream_host rewrite failed: {st_ok}"
        return _audit_wire_forwarded(
            st_ok["result"]["forwarded"],
            expected_method="GET",
            expected_target="/rewritten",
            expected_body=b"",
            expected_client_ip="192.0.2.1",
            expected_xff="192.0.2.1",
            expected_host="backend.svc.local:8080",
            expect_cl_header=False,
        )

    cases.append(
        HiddenCase(
            "det_14_http11_host_and_limits_enforced",
            [
                {"op": "parse_http_request", "raw_b64": _b64e(c14_missing_host)},
                {"op": "parse_http_request", "raw_b64": _b64e(c14_dup_host)},
                {"op": "parse_http_request", "raw_b64": _b64e(c14_bad_ver)},
                {"op": "parse_http_request", "raw_b64": _b64e(c14_oversize), "max_body_bytes": 10},
                {"op": "parse_http_request", "raw_b64": _b64e(c14_too_many_hdrs), "max_header_count": 5},
                {
                    "op": "forward_request",
                    "raw_b64": _b64e(c14_rewrite_ok),
                    "peer_ip": "192.0.2.1",
                    "config": {"upstream_host": "backend.svc.local:8080"},
                },
            ],
            eval_14,
        )
    )

    # -----------------------------------------------------------------------
    # Rand 01: Randomized pipelined mix of GET, chunked POST, and CL POST
    # -----------------------------------------------------------------------
    r1_count = rng.randint(4, 6)
    r1_peer = f"198.51.100.{rng.randint(10, 240)}"
    r1_stream = bytearray()
    r1_expected: list[tuple[str, str, bytes, bool, str, str]] = []
    for i in range(r1_count):
        host = f"svc-{rng.randint(100, 999)}.internal"
        target = f"/r1/{i}/{rng.randint(1000, 9999)}"
        tok = f"tok-{rng.randint(10000, 99999)}"
        kind = i % 3
        if kind == 0:
            req_b = f"GET {target} HTTP/1.1\r\nHost: {host}\r\nX-Req-Tok: {tok}\r\n\r\n".encode("ascii")
            r1_stream.extend(req_b)
            r1_expected.append(("GET", target, b"", False, host, tok))
        elif kind == 1:
            body = f"chunk-payload-{rng.randint(100000, 999999)}-{i}-" .encode("ascii") * rng.randint(2, 5)
            chunk_szs = [rng.randint(3, 11) for _ in range(3)]
            req_b = (
                f"POST {target} HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\nX-Req-Tok: {tok}\r\n\r\n".encode(
                    "ascii"
                )
                + _chunk_encode(body, chunk_szs, ext=f";r={i}")
            )
            r1_stream.extend(req_b)
            r1_expected.append(("POST", target, body, True, host, tok))
        else:
            body = f"cl-body-{rng.randint(100000, 999999)}".encode("ascii")
            req_b = (
                f"POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\nX-Req-Tok: {tok}\r\n\r\n".encode(
                    "ascii"
                )
                + body
            )
            r1_stream.extend(req_b)
            r1_expected.append(("POST", target, body, True, host, tok))

    def make_eval_r1(exp: list[tuple[str, str, bytes, bool, str, str]], peer: str) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 1:
                return False, f"worker error: {res.get('error')}"
            st = res["steps"][0]
            if st["raised"] is not None:
                return False, f"rand pipeline failed: {st}"
            fwds = st["result"]["forwarded"]
            if len(fwds) != len(exp):
                return False, f"expected {len(exp)} forwarded requests, got {len(fwds)}"
            for idx, (m, t, b, ecl, h, tok) in enumerate(exp):
                ok, msg = _audit_wire_forwarded(
                    fwds[idx],
                    expected_method=m,
                    expected_target=t,
                    expected_body=b,
                    expected_client_ip=peer,
                    expected_xff=peer,
                    expected_host=h,
                    expect_cl_header=ecl,
                    must_contain_headers={"X-Req-Tok": tok},
                )
                if not ok:
                    return False, f"rand_01[{idx}]: {msg}"
            return True, "ok"
        return _eval

    cases.append(
        HiddenCase(
            "rand_01_pipelined_chunked_and_cl_mix",
            [{"op": "forward_stream", "raw_b64": _b64e(bytes(r1_stream)), "peer_ip": r1_peer}],
            make_eval_r1(r1_expected, r1_peer),
        )
    )

    # -----------------------------------------------------------------------
    # Rand 02: Randomized smuggling mutation gauntlet (must ALL reject)
    # -----------------------------------------------------------------------
    r2_path = f"/api/{rng.randint(100, 999)}"
    r2_smuggled = f"GET /internal/{rng.randint(1000, 9999)} HTTP/1.1\r\nHost: edge.test\r\n\r\n".encode("ascii")
    r2_cl1 = rng.randint(4, 12)
    r2_cl2 = r2_cl1 + rng.randint(3, 15)
    r2_bad_te = rng.choice(["xchunked", "chunked, cow", "identity, chunked", "chunked-v2"])
    r2_vectors = [
        # Randomized CL.TE
        f"POST {r2_path} HTTP/1.1\r\nHost: edge.test\r\nContent-Length: {len(r2_smuggled) + 5}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode("ascii")
        + r2_smuggled,
        # Randomized TE.CL
        f"POST {r2_path} HTTP/1.1\r\nHost: edge.test\r\nTransfer-Encoding: chunked\r\nContent-Length: {r2_cl1}\r\n\r\n{len(r2_smuggled):x}\r\n".encode("ascii")
        + r2_smuggled
        + b"\r\n0\r\n\r\n",
        # Randomized obfuscated TE
        f"POST {r2_path} HTTP/1.1\r\nHost: edge.test\r\nTransfer-Encoding: {r2_bad_te}\r\n\r\n0\r\n\r\n".encode("ascii"),
        # Randomized conflicting duplicate CL
        f"POST {r2_path} HTTP/1.1\r\nHost: edge.test\r\nContent-Length: {r2_cl1}\r\nContent-Length: {r2_cl2}\r\n\r\n".encode("ascii")
        + (b"X" * r2_cl2),
        # Randomized obs-fold
        f"GET {r2_path} HTTP/1.1\r\nHost: edge.test\r\nX-Fold-{rng.randint(1,99)}: a\r\n b\r\n\r\n".encode("ascii"),
        # Randomized bare LF split
        f"GET {r2_path} HTTP/1.1\r\nHost: edge.test\nX-Evil-{rng.randint(1,99)}: 1\r\n\r\n".encode("ascii"),
    ]
    cases.append(
        HiddenCase(
            "rand_02_smuggling_mutation_gauntlet",
            [{"op": "forward_request", "raw_b64": _b64e(v), "peer_ip": "203.0.113.19"} for v in r2_vectors],
            lambda res: _assert_all_rejected(res),
        )
    )

    # -----------------------------------------------------------------------
    # Rand 03: Randomized Connection-nominated hop-by-hop scrubbing
    # -----------------------------------------------------------------------
    r3_drop = [f"X-Dyn-Drop-{rng.randint(100, 999)}-{i}" for i in range(3)]
    r3_keep = {f"X-Dyn-Keep-{rng.randint(100, 999)}-{i}": f"v{rng.randint(1000, 9999)}" for i in range(2)}
    r3_peer = f"203.0.113.{rng.randint(20, 200)}"
    r3_body = f"body-{rng.randint(1000, 9999)}".encode("ascii")
    r3_lines = [
        f"POST /hop/{rng.randint(1,999)} HTTP/1.1",
        "Host: hop.internal",
        f"Connection: close, {r3_drop[0]}, Host, X-Forwarded-For",
        f"Connection: {r3_drop[1]}, {r3_drop[2]}, X-Real-IP",
        f"Content-Length: {len(r3_body)}",
    ]
    for d in r3_drop:
        r3_lines.append(f"{d}: secret-hop")
    for k, v in r3_keep.items():
        r3_lines.append(f"{k}: {v}")
    r3_raw = ("\r\n".join(r3_lines) + "\r\n\r\n").encode("ascii") + r3_body
    r3_target = r3_lines[0].split(" ")[1]

    def make_eval_r3(
        target: str, body: bytes, peer: str, keep: dict[str, str], drop: list[str]
    ) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 1:
                return False, f"worker error: {res.get('error')}"
            st = res["steps"][0]
            if st["raised"] is not None:
                return False, f"rand_03 failed: {st}"
            return _audit_wire_forwarded(
                st["result"]["forwarded"],
                expected_method="POST",
                expected_target=target,
                expected_body=body,
                expected_client_ip=peer,
                expected_xff=peer,
                expected_host="hop.internal",
                expect_cl_header=True,
                must_contain_headers=keep,
                must_not_contain_headers={d.lower() for d in drop},
            )
        return _eval

    cases.append(
        HiddenCase(
            "rand_03_random_hop_by_hop_scrubbing",
            [{"op": "forward_request", "raw_b64": _b64e(r3_raw), "peer_ip": r3_peer}],
            make_eval_r3(r3_target, r3_body, r3_peer, r3_keep, r3_drop),
        )
    )

    # -----------------------------------------------------------------------
    # Rand 04: Randomized trusted proxy CIDR chain vs forged attacker prefix
    # -----------------------------------------------------------------------
    oct2 = rng.randint(16, 31)
    cidr = f"172.{oct2}.0.0/16"
    proxy_a = f"172.{oct2}.{rng.randint(1, 50)}.{rng.randint(2, 250)}"
    proxy_b = f"172.{oct2}.{rng.randint(51, 100)}.{rng.randint(2, 250)}"
    real_client = f"198.51.100.{rng.randint(5, 250)}"
    forged_ip = f"10.{rng.randint(1, 200)}.{rng.randint(1, 200)}.1"
    untrusted_peer = f"203.0.113.{rng.randint(5, 250)}"

    r4_trusted_raw = (
        f"GET /trust/{rng.randint(1,999)} HTTP/1.1\r\n"
        f"Host: trust.internal\r\n"
        f"X-Forwarded-For: {forged_ip}, {real_client}, {proxy_a}\r\n"
        f"X-Real-IP: {forged_ip}\r\n"
        f"Forwarded: for={forged_ip}\r\n\r\n"
    ).encode("ascii")
    r4_untrusted_raw = (
        f"GET /untrust/{rng.randint(1,999)} HTTP/1.1\r\n"
        f"Host: trust.internal\r\n"
        f"X-Forwarded-For: {forged_ip}, {proxy_a}\r\n"
        f"X-Real-IP: {forged_ip}\r\n\r\n"
    ).encode("ascii")
    r4_t_target = r4_trusted_raw.split(b" ")[1].decode("ascii")
    r4_u_target = r4_untrusted_raw.split(b" ")[1].decode("ascii")

    def make_eval_r4(
        t_target: str,
        u_target: str,
        r_client: str,
        p_a: str,
        p_b: str,
        u_peer: str,
    ) -> Callable[[dict[str, Any]], tuple[bool, str]]:
        def _eval(res: dict[str, Any]) -> tuple[bool, str]:
            if not res.get("ok") or len(res["steps"]) != 2:
                return False, f"worker error: {res.get('error')}"
            for i, st in enumerate(res["steps"]):
                if st["raised"] is not None:
                    return False, f"rand_04 step {i} failed: {st}"
            ok1, m1 = _audit_wire_forwarded(
                res["steps"][0]["result"]["forwarded"],
                expected_method="GET",
                expected_target=t_target,
                expected_body=b"",
                expected_client_ip=r_client,
                expected_xff=f"{r_client}, {p_a}, {p_b}",
                expected_host="trust.internal",
                expect_cl_header=False,
            )
            if not ok1:
                return False, f"trusted chain: {m1}"
            return _audit_wire_forwarded(
                res["steps"][1]["result"]["forwarded"],
                expected_method="GET",
                expected_target=u_target,
                expected_body=b"",
                expected_client_ip=u_peer,
                expected_xff=u_peer,
                expected_host="trust.internal",
                expect_cl_header=False,
            )
        return _eval

    cases.append(
        HiddenCase(
            "rand_04_random_trusted_proxy_cidr_chains",
            [
                {
                    "op": "forward_request",
                    "raw_b64": _b64e(r4_trusted_raw),
                    "peer_ip": proxy_b,
                    "config": {"trusted_proxies": [cidr]},
                },
                {
                    "op": "forward_request",
                    "raw_b64": _b64e(r4_untrusted_raw),
                    "peer_ip": untrusted_peer,
                    "config": {"trusted_proxies": [cidr]},
                },
            ],
            make_eval_r4(r4_t_target, r4_u_target, real_client, proxy_a, proxy_b, untrusted_peer),
        )
    )

    return actual_seed, cases
