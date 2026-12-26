"""Strict RFC 5280 X.509 certificate chain validator (REFERENCE)."""

from __future__ import annotations

from typing import Any

from .hostname import verify_hostname
from .x509_models import Certificate, verify_cert_signature

MAX_CHAIN_DEPTH = 10


def _fail(reason: str) -> dict[str, Any]:
    return {
        "valid": False,
        "error": reason,
        "matched_anchor_cn": None,
        "chain_length": 0,
    }


def _check_validity_window(cert: Certificate, now_ts: int) -> tuple[bool, str | None]:
    if cert.not_before > cert.not_after:
        return False, "invalid_validity_window"
    if now_ts < cert.not_before:
        return False, "certificate_not_yet_valid"
    if now_ts > cert.not_after:
        return False, "certificate_expired"
    return True, None


def _check_issuer_constraints(issuer: Certificate, intermediates_below: int) -> tuple[bool, str | None]:
    if not issuer.is_ca:
        return False, "issuer_not_ca"
    if "keyCertSign" not in issuer.key_usage:
        return False, "missing_key_cert_sign"
    if issuer.path_len_constraint is not None:
        if isinstance(issuer.path_len_constraint, bool) or not isinstance(issuer.path_len_constraint, int):
            return False, "invalid_path_len_constraint"
        if issuer.path_len_constraint < 0:
            return False, "invalid_path_len_constraint"
        if intermediates_below > issuer.path_len_constraint:
            return False, "path_len_constraint_exceeded"
    return True, None


def verify_certificate_chain(
    peer_chain: list[Certificate],
    trust_store: list[Certificate],
    hostname: str,
    now_ts: int,
) -> dict[str, Any]:
    """Validate an X.509 chain under RFC 5280, RFC 6125, and NIST P-256 ECDSA."""
    if not peer_chain:
        return _fail("empty_chain")
    if not trust_store:
        return _fail("empty_trust_store")

    leaf = peer_chain[0]

    # 1. Hostname verification on leaf (RFC 6125 / SAN precedence / strict wildcards / IP)
    ok_host, host_err = verify_hostname(leaf, hostname)
    if not ok_host:
        return _fail(host_err or "hostname_mismatch")

    # 2. Leaf validity window (`not_before <= now_ts <= not_after`)
    ok_leaf_time, leaf_time_err = _check_validity_window(leaf, now_ts)
    if not ok_leaf_time:
        return _fail(leaf_time_err or "leaf_validity_failed")

    leaf_fp = leaf.fingerprint()

    # 3. Direct trust-anchor pin check (explicitly pinned leaf in trust_store)
    for anchor in trust_store:
        if (
            anchor.fingerprint() == leaf_fp
            and anchor.public_key_xy == leaf.public_key_xy
            and anchor.subject_cn == leaf.subject_cn
        ):
            ok_anc_time, anc_time_err = _check_validity_window(anchor, now_ts)
            if not ok_anc_time:
                return _fail(anc_time_err or "anchor_validity_failed")
            if not verify_cert_signature(leaf, anchor):
                return _fail("invalid_signature")
            return {
                "valid": True,
                "error": None,
                "matched_anchor_cn": anchor.subject_cn,
                "chain_length": 1,
            }

    intermediates_pool = peer_chain[1:]
    last_error: list[str | None] = [None]

    def _record_error(err: str) -> None:
        if last_error[0] is None:
            last_error[0] = err

    def _walk(
        curr: Certificate,
        intermediates_count: int,
        visited_fps: frozenset[str],
    ) -> tuple[bool, str | None, int]:
        if intermediates_count > MAX_CHAIN_DEPTH:
            _record_error("chain_too_long")
            return False, None, 0

        # 4a. Attempt to anchor directly to an explicit trust_store root
        for anchor in trust_store:
            if curr.issuer_cn != anchor.subject_cn:
                continue
            if curr.authority_key_id != anchor.subject_key_id:
                _record_error("authority_key_id_mismatch")
                continue
            if not verify_cert_signature(curr, anchor):
                _record_error("invalid_signature")
                continue
            ok_t, t_err = _check_validity_window(anchor, now_ts)
            if not ok_t:
                _record_error(t_err or "anchor_validity_failed")
                continue
            ok_c, c_err = _check_issuer_constraints(anchor, intermediates_count)
            if not ok_c:
                _record_error(c_err or "issuer_constraints_failed")
                continue
            return True, anchor.subject_cn, intermediates_count + 2

        # 4b. Step to an unvisited intermediate in peer_chain[1:]
        for cand in intermediates_pool:
            cand_fp = cand.fingerprint()
            if cand_fp in visited_fps:
                continue
            if curr.issuer_cn != cand.subject_cn:
                continue
            if curr.authority_key_id != cand.subject_key_id:
                _record_error("authority_key_id_mismatch")
                continue
            if not verify_cert_signature(curr, cand):
                _record_error("invalid_signature")
                continue
            ok_t, t_err = _check_validity_window(cand, now_ts)
            if not ok_t:
                _record_error(t_err or "intermediate_validity_failed")
                continue
            ok_c, c_err = _check_issuer_constraints(cand, intermediates_count)
            if not ok_c:
                _record_error(c_err or "issuer_constraints_failed")
                continue
            ok, anchor_cn, total_len = _walk(
                cand,
                intermediates_count + 1,
                visited_fps | {cand_fp},
            )
            if ok:
                return True, anchor_cn, total_len

        return False, None, 0

    ok, matched_cn, total_len = _walk(leaf, 0, frozenset({leaf_fp}))
    if ok:
        return {
            "valid": True,
            "error": None,
            "matched_anchor_cn": matched_cn,
            "chain_length": total_len,
        }
    return _fail(last_error[0] or "untrusted_root")
