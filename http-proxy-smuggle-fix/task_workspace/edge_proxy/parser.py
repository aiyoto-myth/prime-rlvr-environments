"""HTTP/1.1 request parser (UNPATCHED - contains RFC 9112 security bugs)."""

from __future__ import annotations

from .models import FramingError, HeaderInjectionError, HttpRequest, RequestSyntaxError


def _parse_chunked_body(buf: bytes, max_body_bytes: int) -> tuple[bytes, bytes]:
    """Decode a chunked transfer body (BUGGY: loose delimiters and int(..., 16))."""
    out = bytearray()
    pos = 0
    n = len(buf)
    while True:
        nl = buf.find(b"\n", pos)
        if nl == -1:
            raise FramingError("unterminated chunk size line")
        size_line = buf[pos:nl].strip().decode("latin-1")
        size_token = size_line.split(";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError as exc:
            raise FramingError(f"invalid chunk size: {size_token!r}") from exc
        pos = nl + 1
        if chunk_size == 0:
            # Skip optional trailers until blank line
            while pos < n:
                end = buf.find(b"\n", pos)
                if end == -1:
                    pos = n
                    break
                line = buf[pos:end].rstrip(b"\r")
                pos = end + 1
                if line == b"":
                    break
            return bytes(out), buf[pos:]
        if pos + chunk_size > n:
            raise FramingError("truncated chunk data")
        out.extend(buf[pos : pos + chunk_size])
        if len(out) > max_body_bytes:
            raise FramingError("chunked body exceeds max_body_bytes")
        pos += chunk_size
        if buf[pos : pos + 2] == b"\r\n":
            pos += 2
        elif buf[pos : pos + 1] == b"\n":
            pos += 1
        else:
            raise FramingError("missing CRLF after chunk data")


def parse_http_request(
    raw: bytes,
    max_body_bytes: int = 1_048_576,
    max_header_count: int = 100,
) -> tuple[HttpRequest, bytes]:
    """Parse one HTTP/1.1 request from `raw` and return (request, remaining_bytes)."""
    if not raw:
        raise RequestSyntaxError("empty request buffer")

    sep = b"\r\n\r\n"
    idx = raw.find(sep)
    if idx == -1:
        # BUG 3: falls back to bare LF separator
        sep = b"\n\n"
        idx = raw.find(sep)
        if idx == -1:
            raise RequestSyntaxError("incomplete header block")

    head_bytes = raw[:idx]
    rest = raw[idx + len(sep) :]

    # BUG 3: splitlines() accepts bare CR/LF line endings
    lines = head_bytes.decode("latin-1").splitlines()
    if not lines:
        raise RequestSyntaxError("missing request line")

    parts = lines[0].split()
    if len(parts) != 3:
        raise RequestSyntaxError("malformed request line")
    method, target, version = parts
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise RequestSyntaxError(f"unsupported HTTP version: {version}")

    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        # BUG 3: silently unfolds obs-fold continuation lines
        if line.startswith((" ", "\t")) and headers:
            prev_k, prev_v = headers[-1]
            headers[-1] = (prev_k, f"{prev_v} {line.strip()}")
            continue
        if ":" not in line:
            raise HeaderInjectionError(f"malformed header line: {line!r}")
        raw_name, raw_val = line.split(":", 1)
        # BUG 3: strips whitespace before colon (allows `Transfer-Encoding : chunked`)
        name = raw_name.strip()
        val = raw_val.strip()
        headers.append((name, val))

    if len(headers) > max_header_count:
        raise RequestSyntaxError("too many headers")

    # BUG 1 & BUG 2: collapses headers into a dict, silently dropping duplicate CL/TE!
    header_map: dict[str, str] = {}
    for k, v in headers:
        header_map[k.lower()] = v

    if version == "HTTP/1.1" and "host" not in header_map:
        raise RequestSyntaxError("missing Host header")

    body = b""
    had_body_framing = False

    # BUG 1: prioritizes Content-Length over Transfer-Encoding (CL.TE desync)
    # BUG 2: uses int() directly (accepts +5, -1, 1_0, unicode digits) & ignores duplicate CL
    if "content-length" in header_map:
        had_body_framing = True
        try:
            cl = int(header_map["content-length"])
        except ValueError as exc:
            raise FramingError("invalid Content-Length") from exc
        if cl < 0 or cl > max_body_bytes:
            raise FramingError("Content-Length out of bounds")
        if len(rest) < cl:
            raise FramingError("truncated request body")
        body = rest[:cl]
        rest = rest[cl:]
    elif "transfer-encoding" in header_map:
        had_body_framing = True
        te_val = header_map["transfer-encoding"].lower()
        # BUG 1: only matches exact "chunked"; obfuscated TE falls through with empty body!
        if te_val == "chunked":
            body, rest = _parse_chunked_body(rest, max_body_bytes)
        else:
            body = b""

    req = HttpRequest(
        method=method,
        target=target,
        version=version,
        headers=headers,
        body=body,
        had_body_framing=had_body_framing,
    )
    return req, rest


def parse_http_stream(
    raw: bytes,
    max_body_bytes: int = 1_048_576,
    max_header_count: int = 100,
) -> list[HttpRequest]:
    """Parse all pipelined HTTP/1.1 requests from a byte stream."""
    requests: list[HttpRequest] = []
    remaining = raw
    while remaining:
        req, remaining = parse_http_request(
            remaining,
            max_body_bytes=max_body_bytes,
            max_header_count=max_header_count,
        )
        requests.append(req)
    return requests
