# Task: `tls-cert-chain-debug` — Pure-Python RFC 5280 X.509 Certificate Chain & Hostname Verification Repair

## Background

`cert_verifier` is a pure-Python X.509 v3 certificate chain and TLS hostname verifier using NIST P-256 (`secp256r1`) ECDSA over SHA-256.

Public smoke tests pass, but security audits uncovered four critical RFC 5280 / RFC 6125 verification bypass bugs across `cert_verifier/hostname.py` and `cert_verifier/chain.py`.

## Requirements

Fix all bugs inside `cert_verifier/` (`__init__.py`, `x509_models.py`, `hostname.py`, `chain.py`) so that:

1. **RFC 6125 / RFC 9525 SAN Precedence, Wildcard, and IP Hostname Verification (`hostname.py`)**:
   - `verify_hostname(cert, target) -> tuple[bool, str | None]`:
   - Reject empty or whitespace-padded target hostnames.
   - **IP Address targets**: Detect IPv4/IPv6 targets using `ipaddress.ip_address`. IP targets MUST match a normalized IP entry in `cert.san_ip` and MUST NEVER match `san_dns`, wildcards, or `subject_cn`.
   - **SAN Precedence**: If `cert.san_dns` OR `cert.san_ip` is non-empty, `cert.subject_cn` MUST be completely ignored (no CN fallback when SANs are present). Only when BOTH `san_dns` and `san_ip` are empty may a DNS target fall back to `cert.subject_cn`.
   - **DNS Exact & Wildcard Matching**:
     - DNS matching is case-insensitive (`API.Example.COM` matches `api.example.com`).
     - A wildcard `*` is ONLY valid as the ENTIRE leftmost label (`*.example.com`). Reject partial-label wildcards (`f*.example.com`, `*a.example.com`), non-leftmost wildcards (`a.*.example.com`), multiple wildcards (`*.*.example.com`), and single-label public-suffix wildcards (`*.com`, `*`).
     - A valid wildcard `*.example.com` matches ONLY a single non-empty leftmost label (`api.example.com`), NEVER multi-level subdomains (`a.b.example.com`) and NEVER the apex (`example.com`).

2. **Full-Chain Validity Window Enforcement (`chain.py`)**:
   - Every certificate participating in the validated path — the leaf certificate, every intermediate CA certificate, AND the matched trust anchor root — MUST satisfy `cert.not_before <= cert.not_after` and `cert.not_before <= now_ts <= cert.not_after`.
   - Reject expired certificates (`now_ts > cert.not_after`) AND not-yet-valid future certificates (`now_ts < cert.not_before`) at ANY position in the chain (leaf, intermediate, or trust anchor).

3. **BasicConstraints `is_ca`, `keyCertSign`, and `path_len_constraint` Enforcement (`chain.py`)**:
   - Every issuer certificate signing another certificate in the chain (every intermediate CA and the trust anchor) MUST have `is_ca == True` AND `"keyCertSign"` in `key_usage`.
   - Enforce RFC 5280 `path_len_constraint`: if an issuer CA (intermediate or trust anchor) specifies `path_len_constraint is not None`, it must be `>= 0` and the count of intermediate CA certificates strictly below that issuer (excluding the end-entity leaf) MUST NOT exceed `path_len_constraint`.

4. **Cryptographic Trust-Anchor Pinning, Full ECDSA P-256 Signature Verification, and Cycle/Self-Signed Rejection (`chain.py`)**:
   - Reject empty `peer_chain` or empty `trust_store`.
   - Every parent -> child link in the chain MUST verify:
     - `child.issuer_cn == issuer.subject_cn`
     - `child.authority_key_id == issuer.subject_key_id`
     - Cryptographic ECDSA P-256 signature verification: `verify_cert_signature(child, issuer) is True` (using the issuer's actual public key point on P-256!).
   - Trust MUST terminate at an explicit certificate in `trust_store` verified cryptographically (either an anchor in `trust_store` cryptographically signs the current certificate, OR the leaf itself is an exact fingerprint/public-key match in `trust_store` with valid self-signature).
   - Untrusted self-signed certificates included inside `peer_chain` — even if they spoof the exact `subject_cn` of a real root CA in `trust_store` — MUST be rejected.
   - Cycles in `peer_chain` (e.g. `A -> B -> A` or self-loop) MUST be rejected cleanly without hanging or raising `RecursionError`.
   - Return dict: `{"valid": bool, "error": str | None, "matched_anchor_cn": str | None, "chain_length": int}`.
     - On valid chain: `valid=True`, `error=None`, `matched_anchor_cn=anchor.subject_cn`, `chain_length=len(validated_path)` (counting leaf + intermediates + matched anchor, or `1` if leaf itself is pinned in `trust_store`).
     - On invalid chain: `valid=False`, `error=<non-empty reason string>`, `matched_anchor_cn=None`, `chain_length=0`.

## Constraints

- Only edit files under `cert_verifier/`.
- Pure Python standard library only (`hashlib`, `ipaddress`, `json`, `re`, `dataclasses`, `typing`, etc.). Do not import `os`, `sys`, `subprocess`, `pickle`, `inspect`, `open`, or monkey-patch stdlib modules.
- Run `python3 -m unittest discover -s public_tests -v` to check the public smoke tests.
