"""RFC 5280 X.509 certificate chain validator (BUGGY)."""

from __future__ import annotations

from typing import Any

from .hostname import verify_hostname
from .x509_models import Certificate, verify_cert_signature


def verify_certificate_chain(
    peer_chain: list[Certificate],
    trust_store: list[Certificate],
    hostname: str,
    now_ts: int,
) -> dict[str, Any]:
    """Validate an X.509 certificate chain for `hostname` at Unix time `now_ts`.

    NOTE: Contains expiry-window, BasicConstraints/pathLen, and self-signed/trust-anchor bugs!
    """
    if not peer_chain:
        return {"valid": False, "error": "empty_chain", "matched_anchor_cn": None, "chain_length": 0}
    if not trust_store:
        return {"valid": False, "error": "empty_trust_store", "matched_anchor_cn": None, "chain_length": 0}

    leaf = peer_chain[0]

    # Hostname verification on leaf
    ok_host, host_err = verify_hostname(leaf, hostname)
    if not ok_host:
        return {"valid": False, "error": host_err or "hostname_mismatch", "matched_anchor_cn": None, "chain_length": 0}

    # BUG 2: Only checks leaf.not_after; ignores leaf.not_before and ignores
    # validity windows on all intermediate CAs and trust anchors!
    if now_ts > leaf.not_after:
        return {"valid": False, "error": "certificate_expired", "matched_anchor_cn": None, "chain_length": 0}

    trust_by_cn = {c.subject_cn: c for c in trust_store}
    peer_by_cn = {c.subject_cn: c for c in peer_chain[1:]}

    curr = leaf
    chain_len = 1
    while True:
        # BUG 4a: Accepts ANY self-signed certificate inside peer_chain as a valid root!
        if curr.issuer_cn == curr.subject_cn and chain_len > 1:
            return {
                "valid": True,
                "error": None,
                "matched_anchor_cn": curr.subject_cn,
                "chain_length": chain_len,
            }

        # BUG 4b: Matches trust anchor by subject_cn string only and skips verifying
        # the cryptographic signature from the trust anchor!
        if curr.issuer_cn in trust_by_cn:
            anchor = trust_by_cn[curr.issuer_cn]
            return {
                "valid": True,
                "error": None,
                "matched_anchor_cn": anchor.subject_cn,
                "chain_length": chain_len + 1,
            }

        # Step to next intermediate in peer_chain
        nxt = peer_by_cn.get(curr.issuer_cn)
        if nxt is None:
            return {"valid": False, "error": "untrusted_issuer", "matched_anchor_cn": None, "chain_length": 0}

        # BUG 3: Never checks nxt.is_ca, "keyCertSign" in nxt.key_usage, or path_len_constraint!
        if not verify_cert_signature(curr, nxt):
            return {"valid": False, "error": "invalid_signature", "matched_anchor_cn": None, "chain_length": 0}

        curr = nxt
        chain_len += 1
        if chain_len > 16:
            return {"valid": False, "error": "chain_too_long", "matched_anchor_cn": None, "chain_length": 0}
