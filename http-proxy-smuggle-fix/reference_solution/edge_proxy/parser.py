"""Hardened RFC 9110 / RFC 9112 HTTP/1.1 request parser (reference solution)."""

from __future__ import annotations

import re

from .models import FramingError, HeaderInjectionError, HttpRequest, RequestSyntaxError

_TCHAR_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$", re.ASCII)
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$", re.ASCII)
_HEX_DIGITS_RE = re.compile(r"^[0-9A-Fa-f]+$", re.ASCII)

_FORBIDDEN_TRAILER_HEADERS = frozenset(
    {
        "authorization",
        "connection",
        "content-length",
        "forwarded",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "x-forwarded-for",
        "x-real-ip",
    }
)


def validate_token(token: str, label: str = "header name") -> None:
    if not token or not _TCHAR_RE.match(token):
        raise HeaderInjectionError(f"invalid {label}: {token!r}")


def validate_header_value(value: str) -> None:
    for ch in value:
        code = ord(ch)
        if code == 0x09:
            continue
        if code < 0x20 or code == 0x7F or code > 0xFF:
            raise HeaderInjectionError(f"forbidden control/non-latin1 char in header value: {code:#x}")


def validate_visible_ascii(value: str, label: str = "value") -> None:
    if not value:
        raise HeaderInjectionError(f"empty {label}")
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            raise HeaderInjectionError(f"invalid character {code:#x} in {label}")


def _parse_header_line(raw_line: bytes) -> tuple[str, str]:
    if b"\r" in raw_line or b"\n" in raw_line:
        raise HeaderInjectionError("bare CR or LF inside header line")
    if not raw_line:
        raise HeaderInjectionError("empty header line")
    if raw_line[0:1] in (b" ", b"\t"):
        raise HeaderInjectionError("obs-fold header continuation is forbidden (RFC 9112 §5.2)")
    colon_idx = raw_line.find(b":")
    if colon_idx <= 0:
        raise HeaderInjectionError("malformed header line missing field-name or colon")

    raw_name = raw_line[:colon_idx]
    raw_val = raw_line[colon_idx + 1 :]

    try:
        name = raw_name.decode("ascii")
    except UnicodeDecodeError as exc:
        raise HeaderInjectionError("non-ASCII header field name") from exc

    # RFC 9112 §5.1: NO whitespace allowed between field-name and colon
    validate_token(name, label="header name")

    val_raw_str = raw_val.decode("latin-1")
    validate_header_value(val_raw_str)
    val = val_raw_str.strip(" \t")
    return name, val


def _parse_chunked_body(buf: bytes, max_body_bytes: int) -> tuple[bytes, bytes]:
    """Strict RFC 9112 §7.1 chunked transfer decoder."""
    out = bytearray()
    pos = 0
    buf_len = len(buf)

    while True:
        crlf = buf.find(b"\r\n", pos)
        if crlf == -1:
            raise FramingError("unterminated chunk size line")

        size_line_bytes = buf[pos:crlf]
        if b"\r" in size_line_bytes or b"\n" in size_line_bytes:
            raise FramingError("bare CR or LF in chunk size line")

        size_line = size_line_bytes.decode("latin-1")
        if ";" in size_line:
            size_part, ext_part = size_line.split(";", 1)
            validate_header_value(ext_part)
            size_token = size_part.rstrip(" \t")
        else:
            size_token = size_line

        if not _HEX_DIGITS_RE.match(size_token):
            raise FramingError(f"invalid chunk size token: {size_token!r}")

        chunk_size = int(size_token, 16)
        pos = crlf + 2

        if chunk_size == 0:
            # Parse optional trailer fields until empty CRLF line
            while True:
                t_crlf = buf.find(b"\r\n", pos)
                if t_crlf == -1:
                    raise FramingError("unterminated chunked trailer section")
                trailer_line = buf[pos:t_crlf]
                pos = t_crlf + 2
                if trailer_line == b"":
                    return bytes(out), buf[pos:]
                t_name, _ = _parse_header_line(trailer_line)
                if t_name.lower() in _FORBIDDEN_TRAILER_HEADERS:
                    raise FramingError(f"forbidden trailer header: {t_name}")

        if len(out) + chunk_size > max_body_bytes:
            raise FramingError("chunked body exceeds max_body_bytes")
        if pos + chunk_size + 2 > buf_len:
            raise FramingError("truncated chunk data")
        if buf[pos + chunk_size : pos + chunk_size + 2] != b"\r\n":
            raise FramingError("missing CRLF terminator after chunk data")

        out.extend(buf[pos : pos + chunk_size])
        pos += chunk_size + 2


def parse_http_request(
    raw: bytes,
    max_body_bytes: int = 1_048_576,
    max_header_count: int = 100,
) -> tuple[HttpRequest, bytes]:
    """Strictly parse a single RFC 9112 HTTP/1.1 request and return (request, remaining)."""
    if not raw:
        raise RequestSyntaxError("empty request buffer")

    idx = raw.find(b"\r\n\r\n")
    if idx == -1:
        # Distinguish bare-LF line-ending injection from an incomplete buffer
        if b"\n\n" in raw or (b"\n" in raw and b"\r\n" not in raw):
            raise HeaderInjectionError("bare LF line ending is forbidden (RFC 9112 §2.2)")
        raise RequestSyntaxError("incomplete HTTP header block")

    head_bytes = raw[:idx]
    rest = raw[idx + 4 :]

    raw_lines = head_bytes.split(b"\r\n")
    if not raw_lines or not raw_lines[0]:
        raise RequestSyntaxError("missing request line")

    req_line_bytes = raw_lines[0]
    if b"\r" in req_line_bytes or b"\n" in req_line_bytes:
        raise HeaderInjectionError("bare CR or LF in request line")

    try:
        req_line = req_line_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RequestSyntaxError("non-ASCII request line") from exc

    parts = req_line.split(" ")
    if len(parts) != 3:
        raise RequestSyntaxError(f"malformed request line: {req_line!r}")

    method, target, version = parts
    validate_token(method, label="HTTP method")
    validate_visible_ascii(target, label="request-target")
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise RequestSyntaxError(f"unsupported HTTP version: {version!r}")

    header_lines = raw_lines[1:]
    if len(header_lines) > max_header_count:
        raise RequestSyntaxError(f"header count {len(header_lines)} exceeds max {max_header_count}")

    headers: list[tuple[str, str]] = []
    cl_values: list[str] = []
    te_values: list[str] = []
    host_values: list[str] = []

    for hline in header_lines:
        name, val = _parse_header_line(hline)
        headers.append((name, val))
        kl = name.lower()
        if kl == "content-length":
            cl_values.append(val)
        elif kl == "transfer-encoding":
            te_values.append(val)
        elif kl == "host":
            host_values.append(val)

    if version == "HTTP/1.1":
        if len(host_values) != 1:
            raise RequestSyntaxError(f"HTTP/1.1 requires exactly one Host header (got {len(host_values)})")
        validate_visible_ascii(host_values[0], label="Host header")
    elif len(host_values) > 1:
        raise RequestSyntaxError("duplicate Host header")

    # RFC 9112 §6.3(3): Reject any request carrying both Transfer-Encoding and Content-Length
    if cl_values and te_values:
        raise FramingError("conflicting Transfer-Encoding and Content-Length headers (CL.TE / TE.CL)")

    body = b""
    had_body_framing = False

    if te_values:
        had_body_framing = True
        if len(te_values) > 1:
            raise FramingError("multiple Transfer-Encoding headers are rejected")
        codings = [tok.strip(" \t").lower() for tok in te_values[0].split(",")]
        if not codings or any(c == "" for c in codings):
            raise FramingError("empty Transfer-Encoding coding")
        if codings != ["chunked"]:
            raise FramingError(f"unsupported or obfuscated Transfer-Encoding: {te_values[0]!r}")
        body, rest = _parse_chunked_body(rest, max_body_bytes)
    elif cl_values:
        had_body_framing = True
        if len(cl_values) > 1:
            raise FramingError("duplicate Content-Length headers are rejected")
        cl_str = cl_values[0]
        if not _ASCII_DIGITS_RE.match(cl_str):
            raise FramingError(f"invalid Content-Length value: {cl_str!r}")
        cl = int(cl_str)
        if cl > max_body_bytes:
            raise FramingError(f"Content-Length {cl} exceeds max_body_bytes {max_body_bytes}")
        if len(rest) < cl:
            raise FramingError("truncated request body")
        body = rest[:cl]
        rest = rest[cl:]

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
