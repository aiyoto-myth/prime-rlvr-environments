"""Data models and exceptions for `edge_proxy`."""

from __future__ import annotations

from dataclasses import dataclass


class ProxyError(ValueError):
    """Base error raised for malformed or unsafe HTTP/1.1 requests."""


class RequestSyntaxError(ProxyError):
    """Raised when request line, HTTP version, Host, or header limits are invalid."""


class FramingError(ProxyError):
    """Raised on ambiguous, conflicting, obfuscated, or truncated message framing."""


class HeaderInjectionError(ProxyError):
    """Raised on CRLF/CR/LF/NUL/CTL injection, obs-fold, or invalid header syntax."""


@dataclass(frozen=True)
class HttpRequest:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    body: bytes
    had_body_framing: bool = False


@dataclass(frozen=True)
class ProxyConfig:
    trusted_proxies: tuple[str, ...] = ()
    upstream_host: str | None = None
    max_header_count: int = 100
    max_body_bytes: int = 1_048_576


@dataclass(frozen=True)
class ForwardedRequest:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    body: bytes
    client_ip: str
    raw_wire: bytes
