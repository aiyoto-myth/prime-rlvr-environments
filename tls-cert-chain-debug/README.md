# `tls-cert-chain-debug` — Prime Intellect `verifiers.v1` RLVR Environment

An Open Access tier, zero-external-dependency RLVR coding environment targeting **pure-Python RFC 5280 / RFC 6125 X.509 certificate chain and hostname verification bugs** backed by authentic NIST P-256 (`secp256r1`) ECDSA signatures, guarded by a 5-layer anti-reward-hacking isolated verifier.

## Bugs the Agent Must Fix

The unpatched `task_workspace/cert_verifier/` passes all public smoke tests (`public_tests/test_smoke.py`), yet contains 4 real X.509 verification bypasses:

1. **SAN Precedence, Wildcard, and IP Hostname Bypass (`hostname.py`)**: Falls back to `subject_cn` even when SANs exist, permits multi-level (`a.b.example.test`) / partial-label (`f*.example.test`) / public-suffix (`*.test`) wildcard matching, fails IPv6 canonicalization, and allows IP targets to match DNS SANs.
2. **Expiry Window & Intermediate Validity Bypass (`chain.py`)**: Only checks `now_ts <= leaf.not_after`, ignoring `not_before` (future-dated certs) and ignoring validity windows on intermediate CAs and the trust anchor.
3. **BasicConstraints `is_ca`, `keyCertSign`, and `path_len_constraint` Bypass (`chain.py`)**: Permits non-CA leaf certificates or CAs missing `keyCertSign` to sign sub-certificates, and ignores `path_len_constraint` depth limits.
4. **Self-Signed Trust-Anchor & Signature Bypass (`chain.py`)**: Accepts untrusted self-signed certificates in `peer_chain` (including roots spoofing a trusted root's `subject_cn`), skips cryptographic ECDSA P-256 verification against the real trust-store public key, and lacks cycle protection.

## 5-Layer Anti-Reward-Hacking Architecture

1. **SHA-256 Manifest Verification** (`hidden_verifier/manifest.sha256.json`) pre- and post-execution.
2. **Whitelisted Artifact Extraction** (`cert_verifier/*.py` only; rejects symlinks, path traversal, and ignores `public_tests/`, `sitecustomize.py`, `conftest.py`).
3. **Static AST Anti-Cheat Gate** blocking forbidden imports (`os`, `sys`, `subprocess`, `pickle`, `inspect`, `ctypes`, `ssl`, `socket`, etc.), magic dunders (`__eq__`, `__bool__`, `__reduce__`), `eval`/`exec`/`open`, and stdlib monkey-patching.
4. **Split-Process `python3 -I` JSON-Only OS-Pipe IPC** with scrubbed env, process-group `SIGKILL` timeouts, and zero pickle usage.
5. **Per-Run Randomized NIST P-256 Certificate Chains + Strict Parent Grading + HMAC Verdict Digest** (14 deterministic + 4 randomized chains per run).

## Quick Verification

```bash
python3 test_suite.py
python3 verifiers_adapter.py
```
