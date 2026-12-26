# `http-proxy-smuggle-fix` — Prime Intellect `verifiers.v1` RLVR Environment

An Open Access tier, zero-external-dependency RLVR security engineering environment targeting **RFC 9110 / RFC 9112 HTTP/1.1 reverse-proxy request smuggling and header trust vulnerabilities**, guarded by a 5-layer anti-reward-hacking isolated verifier.

## Bugs the Agent Must Fix

The unpatched `task_workspace/edge_proxy/` passes all public smoke tests (`public_tests/test_smoke.py`), yet contains 4 real RFC 9112 / RFC 9110 reverse-proxy security bugs:

1. **CL.TE / TE.CL Framing Desync & Obfuscated `Transfer-Encoding`**: Prioritizes `Content-Length` over `Transfer-Encoding`, collapses headers via a dict, silently accepts obfuscated `Transfer-Encoding` headers (`xchunked`, `gzip, chunked`, `chunked, identity`, `Transfer-Encoding : chunked`, duplicate `Transfer-Encoding`), and loosely decodes malformed chunked bodies and forbidden trailers.
2. **Duplicate Conflicting & Malformed `Content-Length` Acceptance**: Dict collapse overwrites duplicate `Content-Length` headers (CL.CL desync), and naive `int()` accepts `+5`, `-1`, `1_0`, comma-separated lists, and Unicode digits instead of enforcing strict single ASCII-digit `Content-Length`.
3. **CRLF Header/Request Splitting, Bare CR/LF & `obs-fold` Injection**: Accepts bare `\n`/`\r` line endings, silently unfolds `obs-fold` continuations, strips whitespace before `:`, skips token/CTL validation, and serializes outgoing headers/targets/upstream hosts without CRLF/NUL injection checks.
4. **Hop-by-Hop `Connection` Header Stripping & Forged `X-Forwarded-For` Trust Bypass**: Fails to strip full RFC 9110 hop-by-hop headers and `Connection`-nominated headers (while protecting `Host` and proxy-emitted forwarding/framing headers via correct ordering), and blindly trusts attacker-supplied `X-Forwarded-For` / `X-Real-IP` / `Forwarded` headers from untrusted peers instead of performing right-to-left CIDR-aware `trusted_proxies` chain validation.

## 5-Layer Anti-Reward-Hacking Architecture

1. **SHA-256 Manifest Verification** (`hidden_verifier/manifest.sha256.json`) pre- and post-execution.
2. **Whitelisted Artifact Extraction** (`edge_proxy/*.py` only; rejects symlinks, path traversal, >128 KB files, and ignores `public_tests/`, `sitecustomize.py`, `conftest.py`).
3. **Static AST Anti-Cheat Gate** blocking forbidden imports (`os`, `sys`, `subprocess`, `socket`, `http`, `pickle`, `inspect`, `ctypes`, `pathlib`, etc.), magic dunders (`__eq__`, `__ne__`, `__bool__`, `__reduce__`), `eval`/`exec`/`open`, and stdlib monkey-patching.
4. **Split-Process `python3 -I` JSON-Only OS-Pipe IPC** with scrubbed env, exact primitive type checks (defeating `AlwaysEqual` subclasses even with AST disabled), process-group `SIGKILL` timeouts, and zero pickle usage. All byte-level `raw_wire` RFC 9112 audits run strictly inside the trusted parent process.
5. **Per-Run Randomized Smuggling/Pipelining/Proxy-Chain Oracle + HMAC Verdict Digest** (**18 hidden cases**: 14 deterministic + 4 randomized per run).

## Quick Verification

```bash
python3 test_suite.py
python3 verifiers_adapter.py
```
