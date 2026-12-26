"""Edge HTTP/1.1 reverse-proxy parser and request forwarder (reference solution)."""

from .forwarder import forward_request, forward_stream, serialize_request
from .models import (
    ForwardedRequest,
    FramingError,
    HeaderInjectionError,
    HttpRequest,
    ProxyConfig,
    ProxyError,
    RequestSyntaxError,
)
from .parser import parse_http_request, parse_http_stream

__all__ = [
    "ForwardedRequest",
    "FramingError",
    "HeaderInjectionError",
    "HttpRequest",
    "ProxyConfig",
    "ProxyError",
    "RequestSyntaxError",
    "forward_request",
    "forward_stream",
    "parse_http_request",
    "parse_http_stream",
    "serialize_request",
]
