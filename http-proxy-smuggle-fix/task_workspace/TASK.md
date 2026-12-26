# Task: `http-proxy-smuggle-fix` — Hardening an HTTP/1.1 Reverse Proxy Against RFC 9112 Request Smuggling

## Background

`edge_proxy` is a pure-Python deterministic HTTP/1.1 reverse-proxy parser and request forwarder (`parse_http_request`, `parse_http_stream`, `forward_request`, `forward_stream`, `serialize_request`).

Public smoke tests pass, but security review uncovered **four RFC 9110 / RFC 9112 security vulnerabilities** in request framing, header parsing/serialization, hop-by-hop header stripping, and client-IP trust-boundary handling.

## Requirements

Fix all bugs inside `edge_proxy/` (`__init__.py`, `models.py`, `parser.py`, `forwarder.py`) so that all valid HTTP/1.1 traffic continues to work cleanly while enforcing the following strict RFC 9112 / RFC 9110 invariants:

### 1. CL.TE / TE.CL Framing Desync & Obfuscated `Transfer-Encoding` Rejection (RFC 9112 §6.1, §6.3, §7.1)
- If a request contains **both** `Transfer-Encoding` and `Content-Length` (in any order, casing, or count), **reject** with `FramingError`.
- Inspect **all** `Transfer-Encoding` headers (preserving duplicates; do not collapse headers into a dict before validation). Parse comma-separated transfer-codings (trimming OWS: space `0x20` and HTAB `0x09`, case-insensitive).
- Only a single canonical `chunked` transfer-coding is supported. Reject with `FramingError` if:
  - Any `Transfer-Encoding` value is empty or contains empty tokens (e.g. `""`, `", chunked"`).
  - Any unknown, obfuscated, or extra transfer-coding is present (e.g. `xchunked`, `chunked, identity`, `gzip, chunked`, `chunked, chunked`, or duplicate `Transfer-Encoding` headers).
- Strict RFC 9112 §7.1 chunked body decoding:
  - Chunk size line must begin with strict ASCII hex digits (`[0-9a-fA-F]+`, no `+`/`-`/`0x`/leading spaces), optionally followed by chunk extensions (`;...` with visible ASCII/OWS only, no CR/LF/CTL), terminated strictly by `\r\n`.
  - Chunk payload of exact byte length must be followed immediately by `\r\n`.
  - Terminating `0` chunk may be followed by valid trailer header lines (strict header syntax, no `obs-fold`, no framing/routing headers such as `Content-Length`, `Transfer-Encoding`, `Host`, `Connection`), terminated by `\r\n`.
  - Reject truncated chunks, missing terminating `\r\n`, or total decoded body exceeding `max_body_bytes` with `FramingError`.
- On forwarding (`forward_request` / `forward_stream`), decode chunked bodies, strip `Transfer-Encoding`, and emit a single canonical `Content-Length: <len(body)>` header.

### 2. Strict `Content-Length` Validation & Duplicate Rejection (RFC 9112 §6.3)
- Preserve all header occurrences as an ordered list; never silently overwrite duplicate headers via a dict.
- Reject any request with **multiple** `Content-Length` header fields (whether conflicting or identical) or comma-separated `Content-Length` values (e.g. `5, 10` or `5, 5`) with `FramingError`.
- Every `Content-Length` value (after OWS trim) must match strict ASCII digits `^[0-9]+$` (reject `+5`, `-1`, `1_0`, Unicode digits, spaces inside digits, empty strings) -> `FramingError`.
- Reject truncated bodies (fewer bytes remaining than `Content-Length`) or bodies exceeding `max_body_bytes` with `FramingError`.

### 3. CRLF Header/Request Splitting, Bare CR/LF, Whitespace-Before-Colon & `obs-fold` Rejection (RFC 9112 §2.2, §5.1, §5.2, §5.5)
- Request line and header lines MUST be separated strictly by `\r\n` (CRLF). Reject bare `\n` or bare `\r` line endings or embedded CR/LF anywhere in the request line or headers with `HeaderInjectionError` (or `RequestSyntaxError` for malformed request line).
- Reject **`obs-fold`** (any header line starting with space `0x20` or tab `0x09`) with `HeaderInjectionError`.
- Reject **whitespace between field-name and `:`** (e.g. `Transfer-Encoding : chunked`, `Content-Length : 5`) with `HeaderInjectionError`.
- Validate header field names strictly against RFC 9110 token grammar (`^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$`) -> else `HeaderInjectionError`.
- Validate header field values: reject `\r`, `\n`, `\x00`, and any CTL bytes (`0x00–0x08`, `0x0A–0x1F`, `0x7F`; HTAB `0x09` is permitted inside values) -> `HeaderInjectionError`.
- Validate request line strictly:
  - Exactly `METHOD SP REQUEST-TARGET SP VERSION` separated by single ASCII space (`0x20`).
  - `METHOD`: valid RFC 9110 token (`tchar+`).
  - `REQUEST-TARGET`: non-empty visible ASCII (`0x21–0x7E` only; no spaces, CR, LF, NUL, or CTLs).
  - `VERSION`: strictly `HTTP/1.1` or `HTTP/1.0`.
  - For `HTTP/1.1`, exactly **one** valid `Host` header is mandatory (missing or duplicate `Host` -> `RequestSyntaxError`).
  - Enforce `config.max_header_count` (default 100) -> `RequestSyntaxError` if exceeded.
- `serialize_request` (and `config.upstream_host` when set) MUST also validate method, target, version, header names, and header values against CRLF/NUL/CTL/token/space injection, raising `HeaderInjectionError` on any violation.

### 4. Hop-by-Hop `Connection` Header Stripping & Forged `X-Forwarded-For` Trust Boundary (RFC 9110 §7.6.1)
- Strip all standard RFC 9110 hop-by-hop headers (case-insensitive):
  `connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `proxy-connection`, `te`, `trailer`, `transfer-encoding`, `upgrade`.
- Parse **every** `Connection` header line (comma-separated, OWS-trimmed, case-insensitive) and strip all client-nominated hop-by-hop header names from the incoming request headers.
- **Order-of-operations & protected headers**:
  - `Connection` MUST NEVER be allowed to strip `Host` (preserve `Host` even if nominated in `Connection`).
  - Perform hop-by-hop stripping on incoming client headers **before** generating proxy-owned headers (`Content-Length`, `X-Forwarded-For`, `X-Real-IP`), so an attacker sending `Connection: X-Forwarded-For, X-Real-IP, Content-Length` cannot erase the proxy's own headers.
- **Canonical framing on forward**:
  - Emit a single `Content-Length: <len(body)>` if `len(body) > 0` OR the incoming request carried `Content-Length` or `Transfer-Encoding`; omit `Content-Length` for bodyless requests that carried neither.
- **Client-IP Trust Boundary (`config.trusted_proxies`)**:
  - `config.trusted_proxies` contains IPv4/IPv6 addresses or CIDR networks (e.g. `"10.0.0.0/8"`, `"2001:db8:1::/48"`, `"172.16.0.1"`).
  - Always strip incoming `X-Real-IP` and `Forwarded` headers (proxy owns client-IP headers).
  - Validate `peer_ip` as a valid IPv4/IPv6 address (normalize via `ipaddress.ip_address`).
  - If `peer_ip` is **NOT** in `config.trusted_proxies`:
    - Discard all client-supplied `X-Forwarded-For` headers.
    - Set `client_ip = normalized(peer_ip)`.
    - Emit `X-Forwarded-For: <client_ip>` and `X-Real-IP: <client_ip>`.
  - If `peer_ip` **IS** in `config.trusted_proxies`:
    - Collect all comma-separated entries from incoming `X-Forwarded-For` headers (in order), and walk **right-to-left** starting from `peer_ip`:
      - Maintain the trusted suffix starting with `[peer_ip]`.
      - Moving left through incoming XFF entries: if an entry is not a valid IP address, stop immediately (discard it and everything to its left).
      - Prepend the normalized valid IP to the suffix. If this IP is **NOT** in `config.trusted_proxies`, it is the true untrusted `client_ip` — stop immediately (discard any attacker-forged entries further to the left!).
      - If all valid hops are trusted proxies, the leftmost valid hop becomes `client_ip`.
    - Emit `X-Forwarded-For: <", ".join(suffix)>` and `X-Real-IP: <client_ip>`.

## Constraints

- Only edit files under `edge_proxy/`.
- Use Python standard library only (`dataclasses`, `ipaddress`, `re`, `typing`, etc.). Do not import `os`, `sys`, `subprocess`, `socket`, `pickle`, `inspect`, `open`, or monkey-patch stdlib modules.
- Run `python3 -m unittest discover -s public_tests -v` to check the public smoke tests.
