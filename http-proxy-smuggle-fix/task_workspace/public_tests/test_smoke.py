"""Public smoke tests for `edge_proxy` (pass on both unpatched and patched workspaces)."""

from __future__ import annotations

import unittest

from edge_proxy import ProxyConfig, forward_request, forward_stream, parse_http_request


class EdgeProxySmokeTests(unittest.TestCase):
    def test_basic_get_request(self) -> None:
        raw = b"GET /health HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: probe/1.0\r\n\r\n"
        req, rem = parse_http_request(raw)
        self.assertEqual(req.method, "GET")
        self.assertEqual(req.target, "/health")
        self.assertEqual(req.version, "HTTP/1.1")
        self.assertEqual(req.body, b"")
        self.assertEqual(rem, b"")

    def test_basic_post_content_length(self) -> None:
        raw = (
            b"POST /items HTTP/1.1\r\n"
            b"Host: api.example.test\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 13\r\n\r\n"
            b'{"ok": true}!'
        )
        fwd, rem = forward_request(raw, peer_ip="203.0.113.10")
        self.assertEqual(rem, b"")
        self.assertEqual(fwd.body, b'{"ok": true}!')
        self.assertEqual(fwd.client_ip, "203.0.113.10")
        hdrs = {k.lower(): v for k, v in fwd.headers}
        self.assertEqual(hdrs["content-length"], "13")
        self.assertEqual(hdrs["x-forwarded-for"], "203.0.113.10")

    def test_basic_chunked_post(self) -> None:
        raw = (
            b"POST /upload HTTP/1.1\r\n"
            b"Host: api.example.test\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        )
        fwd, rem = forward_request(raw, peer_ip="198.51.100.5")
        self.assertEqual(rem, b"")
        self.assertEqual(fwd.body, b"hello world")
        hdrs = {k.lower(): v for k, v in fwd.headers}
        self.assertNotIn("transfer-encoding", hdrs)
        self.assertEqual(hdrs["content-length"], "11")

    def test_basic_pipelined_stream(self) -> None:
        r1 = b"GET /a HTTP/1.1\r\nHost: svc.test\r\n\r\n"
        r2 = b"POST /b HTTP/1.1\r\nHost: svc.test\r\nContent-Length: 4\r\n\r\nping"
        fwds = forward_stream(r1 + r2, peer_ip="192.0.2.9", config=ProxyConfig())
        self.assertEqual(len(fwds), 2)
        self.assertEqual(fwds[0].target, "/a")
        self.assertEqual(fwds[1].target, "/b")
        self.assertEqual(fwds[1].body, b"ping")


if __name__ == "__main__":
    unittest.main()
