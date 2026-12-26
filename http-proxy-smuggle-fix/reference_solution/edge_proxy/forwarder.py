"""Hardened RFC 9110 / RFC 9112 HTTP/1.1 reverse-proxy forwarder (reference solution)."""

from __future__ import annotations

import ipaddress

from .models import ForwardedRequest, HeaderInjectionError, ProxyConfig, RequestSyntaxError
from .parser import (
    parse_http_request,
    validate_header_value,
    validate_token,
    validate_visible_ascii,
)

_STANDARD_HOP_BY_HOP = frozenset(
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
    }
)

_PROTECTED_HEADERS = frozenset({"host"})
_FORWARDING_HEADERS = frozenset({"x-forwarded-for", "x-real-ip", "forwarded"})


def _parse_trusted_networks(
    trusted_proxies: tuple[str, ...],
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in trusted_proxies:
        cleaned = entry.strip()
        if not cleaned:
            continue
        try:
            nets.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError as exc:
            raise RequestSyntaxError(f"invalid trusted proxy entry: {entry!r}") from exc
    return nets


def _is_trusted_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    return any(addr in net for net in nets)


def _resolve_client_ip_and_xff(
    peer_ip: str,
    incoming_xff_headers: list[str],
    trusted_proxies: tuple[str, ...],
) -> tuple[str, list[str]]:
    try:
        peer_addr = ipaddress.ip_address(peer_ip.strip())
    except ValueError as exc:
        raise RequestSyntaxError(f"invalid peer_ip: {peer_ip!r}") from exc

    peer_norm = str(peer_addr)
    trusted_nets = _parse_trusted_networks(trusted_proxies)

    if not _is_trusted_ip(peer_addr, trusted_nets):
        return peer_norm, [peer_norm]

    raw_hops: list[str] = []
    for hdr_val in incoming_xff_headers:
        for token in hdr_val.split(","):
            tok = token.strip(" \t")
            if tok:
                raw_hops.append(tok)

    suffix: list[str] = [peer_norm]
    client_ip = peer_norm

    for tok in reversed(raw_hops):
        try:
            hop_addr = ipaddress.ip_address(tok)
        except ValueError:
            # Stop trusting at first malformed hop; discard it and everything to its left
            break
        hop_norm = str(hop_addr)
        suffix.insert(0, hop_norm)
        client_ip = hop_norm
        if not _is_trusted_ip(hop_addr, trusted_nets):
            # Found true untrusted client IP; ignore any attacker-forged prefix to its left
            break

    return client_ip, suffix


def serialize_request(
    method: str,
    target: str,
    version: str,
    headers: list[tuple[str, str]],
    body: bytes,
) -> bytes:
    """Strictly validate and serialize an HTTP/1.1 request to RFC 9112 wire bytes."""
    validate_token(method, label="HTTP method")
    validate_visible_ascii(target, label="request-target")
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HeaderInjectionError(f"invalid HTTP version for serialization: {version!r}")

    lines = [f"{method} {target} {version}"]
    for k, v in headers:
        validate_token(k, label="header name")
        validate_header_value(v)
        lines.append(f"{k}: {v}")

    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body


def forward_request(
    raw: bytes,
    peer_ip: str,
    config: ProxyConfig | None = None,
) -> tuple[ForwardedRequest, bytes]:
    """Parse, sanitize, strip hop-by-hop headers, enforce IP trust, and serialize."""
    cfg = config or ProxyConfig()
    req, remaining = parse_http_request(
        raw,
        max_body_bytes=cfg.max_body_bytes,
        max_header_count=cfg.max_header_count,
    )

    if cfg.upstream_host is not None:
        validate_visible_ascii(cfg.upstream_host, label="upstream_host")

    # Collect Connection-nominated hop-by-hop header names across ALL Connection headers
    strip_names: set[str] = set(_STANDARD_HOP_BY_HOP)
    incoming_xff: list[str] = []

    for k, v in req.headers:
        kl = k.lower()
        if kl == "connection":
            for tok in v.split(","):
                name = tok.strip(" \t").lower()
                if name and name not in _PROTECTED_HEADERS:
                    strip_names.add(name)
        elif kl == "x-forwarded-for":
            incoming_xff.append(v)

    # Compute client_ip and sanitized XFF chain BEFORE emitting proxy-owned headers
    client_ip, xff_chain = _resolve_client_ip_and_xff(
        peer_ip=peer_ip,
        incoming_xff_headers=incoming_xff,
        trusted_proxies=cfg.trusted_proxies,
    )

    # Filter incoming headers (hop-by-hop + client forwarding headers + raw Content-Length)
    out_headers: list[tuple[str, str]] = []
    for k, v in req.headers:
        kl = k.lower()
        if kl in strip_names or kl == "content-length" or kl in _FORWARDING_HEADERS:
            continue
        if kl == "host" and cfg.upstream_host is not None:
            out_headers.append(("Host", cfg.upstream_host))
            continue
        out_headers.append((k, v))

    # Emit proxy-owned forwarding and framing headers AFTER hop-by-hop stripping
    out_headers.append(("X-Forwarded-For", ", ".join(xff_chain)))
    out_headers.append(("X-Real-IP", client_ip))

    if len(req.body) > 0 or req.had_body_framing:
        out_headers.append(("Content-Length", str(len(req.body))))

    wire = serialize_request(req.method, req.target, req.version, out_headers, req.body)
    forwarded = ForwardedRequest(
        method=req.method,
        target=req.target,
        version=req.version,
        headers=out_headers,
        body=req.body,
        client_ip=client_ip,
        raw_wire=wire,
    )
    return forwarded, remaining


def forward_stream(
    raw: bytes,
    peer_ip: str,
    config: ProxyConfig | None = None,
) -> list[ForwardedRequest]:
    """Parse and forward all pipelined HTTP/1.1 requests in a byte stream."""
    results: list[ForwardedRequest] = []
    remaining = raw
    while remaining:
        fwd, remaining = forward_request(remaining, peer_ip, config=config)
        results.append(fwd)
    return results
