"""HTTP/1.1 reverse-proxy request forwarder (UNPATCHED - contains security bugs)."""

from __future__ import annotations

from .models import ForwardedRequest, ProxyConfig
from .parser import parse_http_request

# BUG 4: incomplete hop-by-hop list & ignores Connection-nominated headers
_HOP_BY_HOP_BASIC = {"connection", "keep-alive", "transfer-encoding"}


def serialize_request(
    method: str,
    target: str,
    version: str,
    headers: list[tuple[str, str]],
    body: bytes,
) -> bytes:
    """Serialize an HTTP/1.1 request to wire bytes (BUG 3: no CRLF/CTL validation)."""
    lines = [f"{method} {target} {version}"]
    for k, v in headers:
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body


def forward_request(
    raw: bytes,
    peer_ip: str,
    config: ProxyConfig | None = None,
) -> tuple[ForwardedRequest, bytes]:
    """Parse, sanitize, and forward a single HTTP/1.1 request."""
    cfg = config or ProxyConfig()
    req, remaining = parse_http_request(
        raw,
        max_body_bytes=cfg.max_body_bytes,
        max_header_count=cfg.max_header_count,
    )

    out_headers: list[tuple[str, str]] = []
    incoming_xff: list[str] = []

    for k, v in req.headers:
        kl = k.lower()
        if kl in _HOP_BY_HOP_BASIC or kl == "content-length":
            continue
        if kl == "x-forwarded-for":
            incoming_xff.append(v)
            continue
        if kl == "host" and cfg.upstream_host is not None:
            out_headers.append(("Host", cfg.upstream_host))
            continue
        out_headers.append((k, v))

    # BUG 4: blindly trusts client-supplied X-Forwarded-For regardless of trusted_proxies
    if incoming_xff:
        chain_str = ", ".join(incoming_xff) + f", {peer_ip}"
        client_ip = incoming_xff[0].split(",")[0].strip()
    else:
        chain_str = peer_ip
        client_ip = peer_ip

    out_headers.append(("X-Forwarded-For", chain_str))
    # BUG 4: leaves any attacker-supplied X-Real-IP/Forwarded in out_headers!
    if not any(k.lower() == "x-real-ip" for k, _ in out_headers):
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
