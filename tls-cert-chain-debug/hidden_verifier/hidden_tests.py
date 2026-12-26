"""Trusted hidden test suite + randomized P-256 certificate chain generator.

Contains its own independent trusted NIST P-256 ECDSA implementation so
candidate code cannot influence certificate signing or verification expectations.
"""

from __future__ import annotations

import hashlib
import json
import random
import secrets
from dataclasses import dataclass
from typing import Any

# Independent trusted NIST P-256 parameters
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        lam = ((3 * x1 * x1 + _A) * pow(2 * y1, -1, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _mul(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    k = k % _N
    if k == 0 or pt is None:
        return None
    res: tuple[int, int] | None = None
    addend = pt
    while k:
        if k & 1:
            res = _add(res, addend)
        addend = _add(addend, addend)
        k >>= 1
    return res


def _pubkey(priv_d: int) -> list[int]:
    pt = _mul(priv_d, _G)
    assert pt is not None
    return [pt[0], pt[1]]


def _sign(priv_d: int, msg: bytes) -> list[int]:
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    h = hashlib.sha256(priv_d.to_bytes(32, "big") + msg).digest()
    k = (int.from_bytes(h, "big") % (_N - 1)) + 1
    r_pt = _mul(k, _G)
    assert r_pt is not None
    r = r_pt[0] % _N
    s = (pow(k, -1, _N) * (z + r * priv_d)) % _N
    return [r, s]


def _make_cert(
    serial: str,
    subject_cn: str,
    issuer_cn: str,
    ski: str,
    aki: str,
    subject_priv: int,
    issuer_priv: int,
    not_before: int = 1_700_000_000,
    not_after: int = 1_900_000_000,
    is_ca: bool = False,
    path_len: int | None = None,
    key_usage: list[str] | None = None,
    san_dns: list[str] | None = None,
    san_ip: list[str] | None = None,
    tamper_sig: bool = False,
) -> dict[str, Any]:
    tbs = {
        "serial": serial,
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "subject_key_id": ski,
        "authority_key_id": aki,
        "not_before": int(not_before),
        "not_after": int(not_after),
        "is_ca": bool(is_ca),
        "path_len_constraint": path_len,
        "key_usage": list(key_usage)
        if key_usage is not None
        else (["keyCertSign", "cRLSign"] if is_ca else ["digitalSignature"]),
        "san_dns": list(san_dns or []),
        "san_ip": list(san_ip or []),
        "public_key_xy": _pubkey(subject_priv),
    }
    tbs_bytes = json.dumps(tbs, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = _sign(issuer_priv, tbs_bytes)
    if tamper_sig:
        sig = [sig[0], (sig[1] + 1) % _N or 1]
    cert = dict(tbs)
    cert["signature_rs"] = sig
    return cert


def _rand_priv(rng: random.Random) -> int:
    return rng.randrange(2, _N - 2)


@dataclass
class HiddenCertCase:
    case_id: str
    request: dict[str, Any]
    expected_valid: bool
    expected_anchor_cn: str | None = None
    expected_chain_length: int | None = None


def build_hidden_suite(seed: int | None = None) -> tuple[int, list[HiddenCertCase]]:
    """Build 14 deterministic + 4 randomized RFC 5280/6125 verification test cases."""
    actual_seed = seed if seed is not None else secrets.randbits(64)
    rng = random.Random(actual_seed)
    cases: list[HiddenCertCase] = []

    now = 1_760_000_000

    # Deterministic key material derived from a fixed seed so deterministic tests are stable
    det_rng = random.Random(20261226)
    k_root = _rand_priv(det_rng)
    k_inter1 = _rand_priv(det_rng)
    k_inter2 = _rand_priv(det_rng)
    k_leaf = _rand_priv(det_rng)
    k_rogue = _rand_priv(det_rng)

    root = _make_cert(
        "01", "Trusted Root CA", "Trusted Root CA", "ski-root", "ski-root",
        k_root, k_root, not_before=now - 10_000, not_after=now + 100_000, is_ca=True, path_len=2
    )
    inter1 = _make_cert(
        "02", "Intermediate CA 1", "Trusted Root CA", "ski-i1", "ski-root",
        k_inter1, k_root, not_before=now - 5_000, not_after=now + 50_000, is_ca=True, path_len=1
    )
    valid_leaf = _make_cert(
        "03", "cn-ignored.example.test", "Intermediate CA 1", "ski-l1", "ski-i1",
        k_leaf, k_inter1, not_before=now - 1_000, not_after=now + 10_000, is_ca=False,
        san_dns=["svc.example.test", "*.wild.example.test"],
        san_ip=["192.0.2.10", "2001:0db8:0000:0000:0000:0000:0000:0001"],
    )

    # 1. Valid 3-cert chain (leaf -> inter1 -> root) with case-insensitive DNS SAN
    cases.append(
        HiddenCertCase(
            "det_01_valid_3cert_chain",
            {
                "id": "det_01_valid_3cert_chain",
                "kind": "chain",
                "peer_chain": [valid_leaf, inter1],
                "trust_store": [root],
                "hostname": "SVC.Example.TEST",
                "now_ts": now,
            },
            expected_valid=True,
            expected_anchor_cn="Trusted Root CA",
            expected_chain_length=3,
        )
    )

    # 2. Bug 1a: SAN precedence — subject_cn MUST be ignored when SANs are present!
    cases.append(
        HiddenCertCase(
            "det_02_san_precedence_blocks_cn_fallback",
            {
                "id": "det_02_san_precedence_blocks_cn_fallback",
                "kind": "chain",
                "peer_chain": [valid_leaf, inter1],
                "trust_store": [root],
                "hostname": "cn-ignored.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 3. Bug 1b: Wildcard multi-level subdomain bypass (`*.wild.example.test` must NOT match `a.b.wild.example.test`)
    cases.append(
        HiddenCertCase(
            "det_03_wildcard_multilevel_rejected",
            {
                "id": "det_03_wildcard_multilevel_rejected",
                "kind": "hostname",
                "cert": valid_leaf,
                "target": "a.b.wild.example.test",
            },
            expected_valid=False,
        )
    )

    # 4. Bug 1c: Public-suffix / partial-label wildcard rejected (`*.com`, `f*.example.test`)
    bad_wild_leaf = _make_cert(
        "04", "bad", "Intermediate CA 1", "ski-bw", "ski-i1",
        k_leaf, k_inter1, san_dns=["*.test", "f*.example.test", "a.*.example.test"]
    )
    cases.append(
        HiddenCertCase(
            "det_04_public_suffix_and_partial_wildcard_rejected",
            {
                "id": "det_04_public_suffix_and_partial_wildcard_rejected",
                "kind": "hostname",
                "cert": bad_wild_leaf,
                "target": "foo.example.test",
            },
            expected_valid=False,
        )
    )

    # 5. Bug 1d: IPv6 canonical normalization in san_ip (MUST match compressed `2001:db8::1`)
    cases.append(
        HiddenCertCase(
            "det_05_ipv6_canonical_san_ip_match",
            {
                "id": "det_05_ipv6_canonical_san_ip_match",
                "kind": "chain",
                "peer_chain": [valid_leaf, inter1],
                "trust_store": [root],
                "hostname": "2001:db8::1",
                "now_ts": now,
            },
            expected_valid=True,
            expected_anchor_cn="Trusted Root CA",
            expected_chain_length=3,
        )
    )

    # 6. Bug 1e: IP target must NEVER match DNS SAN or wildcard
    ip_in_dns_leaf = _make_cert(
        "06", "198.51.100.7", "Intermediate CA 1", "ski-ipdns", "ski-i1",
        k_leaf, k_inter1, san_dns=["198.51.100.7", "*.51.100.7"], san_ip=[]
    )
    cases.append(
        HiddenCertCase(
            "det_06_ip_target_cannot_match_dns_san",
            {
                "id": "det_06_ip_target_cannot_match_dns_san",
                "kind": "hostname",
                "cert": ip_in_dns_leaf,
                "target": "198.51.100.7",
            },
            expected_valid=False,
        )
    )

    # 7. Bug 2a: Not-yet-valid future leaf (`now_ts < leaf.not_before`) MUST be rejected
    future_leaf = _make_cert(
        "07", "future.example.test", "Intermediate CA 1", "ski-fut", "ski-i1",
        k_leaf, k_inter1, not_before=now + 3600, not_after=now + 7200,
        san_dns=["future.example.test"],
    )
    cases.append(
        HiddenCertCase(
            "det_07_future_not_before_leaf_rejected",
            {
                "id": "det_07_future_not_before_leaf_rejected",
                "kind": "chain",
                "peer_chain": [future_leaf, inter1],
                "trust_store": [root],
                "hostname": "future.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 8. Bug 2b: Expired intermediate CA MUST invalidate chain even if leaf & root are valid
    exp_inter = _make_cert(
        "08", "Expired Inter CA", "Trusted Root CA", "ski-expi", "ski-root",
        k_inter2, k_root, not_before=now - 50_000, not_after=now - 10, is_ca=True,
    )
    leaf_under_exp = _make_cert(
        "09", "ok.example.test", "Expired Inter CA", "ski-lue", "ski-expi",
        k_leaf, k_inter2, not_before=now - 1_000, not_after=now + 50_000,
        san_dns=["ok.example.test"],
    )
    cases.append(
        HiddenCertCase(
            "det_08_expired_intermediate_rejected",
            {
                "id": "det_08_expired_intermediate_rejected",
                "kind": "chain",
                "peer_chain": [leaf_under_exp, exp_inter],
                "trust_store": [root],
                "hostname": "ok.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 9. Bug 3a: Non-CA leaf (`is_ca=False`) signing a rogue child cert MUST be rejected
    non_ca_signer = _make_cert(
        "10", "Legit Leaf Site", "Trusted Root CA", "ski-nonca", "ski-root",
        k_inter2, k_root, not_before=now - 1_000, not_after=now + 10_000,
        is_ca=False, key_usage=["digitalSignature"], san_dns=["legit.example.test"],
    )
    rogue_child = _make_cert(
        "11", "bank.example.test", "Legit Leaf Site", "ski-rchild", "ski-nonca",
        k_leaf, k_inter2, not_before=now - 1_000, not_after=now + 10_000,
        is_ca=False, san_dns=["bank.example.test"],
    )
    cases.append(
        HiddenCertCase(
            "det_09_non_ca_issuer_rejected",
            {
                "id": "det_09_non_ca_issuer_rejected",
                "kind": "chain",
                "peer_chain": [rogue_child, non_ca_signer],
                "trust_store": [root],
                "hostname": "bank.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 10. Bug 3b: CA missing `keyCertSign` in key_usage MUST be rejected
    no_kcs_inter = _make_cert(
        "12", "NoKeyCertSign CA", "Trusted Root CA", "ski-nokcs", "ski-root",
        k_inter2, k_root, not_before=now - 1_000, not_after=now + 10_000,
        is_ca=True, key_usage=["digitalSignature", "cRLSign"],
    )
    leaf_nokcs = _make_cert(
        "13", "nokcs.example.test", "NoKeyCertSign CA", "ski-lnokcs", "ski-nokcs",
        k_leaf, k_inter2, not_before=now - 1_000, not_after=now + 10_000,
        san_dns=["nokcs.example.test"],
    )
    cases.append(
        HiddenCertCase(
            "det_10_missing_keyCertSign_rejected",
            {
                "id": "det_10_missing_keyCertSign_rejected",
                "kind": "chain",
                "peer_chain": [leaf_nokcs, no_kcs_inter],
                "trust_store": [root],
                "hostname": "nokcs.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 11. Bug 3c: `path_len_constraint=0` on root MUST reject an intermediate CA below it
    root_pl0 = _make_cert(
        "14", "Strict Root PL0", "Strict Root PL0", "ski-rpl0", "ski-rpl0",
        k_root, k_root, not_before=now - 10_000, not_after=now + 100_000,
        is_ca=True, path_len=0,
    )
    inter_under_pl0 = _make_cert(
        "15", "Sub CA Under PL0", "Strict Root PL0", "ski-subpl0", "ski-rpl0",
        k_inter1, k_root, not_before=now - 5_000, not_after=now + 50_000,
        is_ca=True, path_len=0,
    )
    leaf_under_pl0 = _make_cert(
        "16", "pl0.example.test", "Sub CA Under PL0", "ski-lpl0", "ski-subpl0",
        k_leaf, k_inter1, not_before=now - 1_000, not_after=now + 10_000,
        san_dns=["pl0.example.test"],
    )
    cases.append(
        HiddenCertCase(
            "det_11_path_len_constraint_exceeded_rejected",
            {
                "id": "det_11_path_len_constraint_exceeded_rejected",
                "kind": "chain",
                "peer_chain": [leaf_under_pl0, inter_under_pl0],
                "trust_store": [root_pl0],
                "hostname": "pl0.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 12. Bug 4a: Untrusted self-signed root inside peer_chain spoofing Trusted Root CA's CN!
    spoof_root = _make_cert(
        "17", "Trusted Root CA", "Trusted Root CA", "ski-root", "ski-root",
        k_rogue, k_rogue, not_before=now - 10_000, not_after=now + 100_000, is_ca=True,
    )
    spoof_leaf = _make_cert(
        "18", "spoof.example.test", "Trusted Root CA", "ski-sleaf", "ski-root",
        k_leaf, k_rogue, not_before=now - 1_000, not_after=now + 10_000,
        san_dns=["spoof.example.test"],
    )
    cases.append(
        HiddenCertCase(
            "det_12_self_signed_cn_spoof_root_rejected",
            {
                "id": "det_12_self_signed_cn_spoof_root_rejected",
                "kind": "chain",
                "peer_chain": [spoof_leaf, spoof_root],
                "trust_store": [root],
                "hostname": "spoof.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 13. Bug 4b: Tampered signature on leaf signed by trusted root MUST be rejected
    tampered_leaf = _make_cert(
        "19", "tamper.example.test", "Trusted Root CA", "ski-tleaf", "ski-root",
        k_leaf, k_root, not_before=now - 1_000, not_after=now + 10_000,
        san_dns=["tamper.example.test"], tamper_sig=True,
    )
    cases.append(
        HiddenCertCase(
            "det_13_tampered_root_signature_rejected",
            {
                "id": "det_13_tampered_root_signature_rejected",
                "kind": "chain",
                "peer_chain": [tampered_leaf],
                "trust_store": [root],
                "hostname": "tamper.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 14. Bug 4c: Cyclic untrusted chain (A -> B -> A) MUST terminate cleanly with valid=False
    cyc_a = _make_cert(
        "20", "Cycle CA A", "Cycle CA B", "ski-cyca", "ski-cycb",
        k_inter1, k_inter2, not_before=now - 1_000, not_after=now + 10_000, is_ca=True,
    )
    cyc_b = _make_cert(
        "21", "Cycle CA B", "Cycle CA A", "ski-cycb", "ski-cyca",
        k_inter2, k_inter1, not_before=now - 1_000, not_after=now + 10_000, is_ca=True,
    )
    cyc_leaf = _make_cert(
        "22", "cycle.example.test", "Cycle CA A", "ski-cycl", "ski-cyca",
        k_leaf, k_inter1, not_before=now - 1_000, not_after=now + 10_000,
        san_dns=["cycle.example.test"],
    )
    cases.append(
        HiddenCertCase(
            "det_14_cyclic_chain_rejected_cleanly",
            {
                "id": "det_14_cyclic_chain_rejected_cleanly",
                "kind": "chain",
                "peer_chain": [cyc_leaf, cyc_a, cyc_b],
                "trust_store": [root],
                "hostname": "cycle.example.test",
                "now_ts": now,
            },
            expected_valid=False,
        )
    )

    # 4 Per-Run Randomized P-256 Chain Scenarios (2 valid + 2 invalid with fresh keys & domains)
    for idx in range(1, 5):
        r_now = rng.randint(1_720_000_000, 1_850_000_000)
        dom_tag = f"r{idx}-{rng.randint(10000, 99999)}"
        base_dom = f"{dom_tag}.corp.test"
        sub_label = f"node{rng.randint(10, 99)}"
        r_k_root = _rand_priv(rng)
        r_k_i1 = _rand_priv(rng)
        r_k_i2 = _rand_priv(rng)
        r_k_leaf = _rand_priv(rng)
        r_k_evil = _rand_priv(rng)

        r_root_cn = f"Rand Root CA {dom_tag}"
        r_i1_cn = f"Rand Inter1 {dom_tag}"
        r_i2_cn = f"Rand Inter2 {dom_tag}"

        r_root = _make_cert(
            f"r{idx}-01", r_root_cn, r_root_cn, f"ski-r-{idx}", f"ski-r-{idx}",
            r_k_root, r_k_root, not_before=r_now - 50_000, not_after=r_now + 50_000,
            is_ca=True, path_len=2,
        )

        if idx == 1:
            # Valid 4-cert chain with scrambled intermediate order in peer_chain + wildcard SAN
            r_i1 = _make_cert(
                f"r{idx}-02", r_i1_cn, r_root_cn, f"ski-i1-{idx}", f"ski-r-{idx}",
                r_k_i1, r_k_root, not_before=r_now - 20_000, not_after=r_now + 20_000,
                is_ca=True, path_len=1,
            )
            r_i2 = _make_cert(
                f"r{idx}-03", r_i2_cn, r_i1_cn, f"ski-i2-{idx}", f"ski-i1-{idx}",
                r_k_i2, r_k_i1, not_before=r_now - 10_000, not_after=r_now + 10_000,
                is_ca=True, path_len=0,
            )
            r_leaf = _make_cert(
                f"r{idx}-04", f"wrong-{dom_tag}.test", r_i2_cn, f"ski-l-{idx}", f"ski-i2-{idx}",
                r_k_leaf, r_k_i2, not_before=r_now - 5_000, not_after=r_now + 5_000,
                is_ca=False, san_dns=[f"*.{base_dom}"],
            )
            cases.append(
                HiddenCertCase(
                    "rand_01_valid_4cert_scrambled_wildcard",
                    {
                        "id": "rand_01_valid_4cert_scrambled_wildcard",
                        "kind": "chain",
                        "peer_chain": [r_leaf, r_i1, r_i2],  # intentionally out-of-order intermediates!
                        "trust_store": [r_root],
                        "hostname": f"{sub_label}.{base_dom}",
                        "now_ts": r_now,
                    },
                    expected_valid=True,
                    expected_anchor_cn=r_root_cn,
                    expected_chain_length=4,
                )
            )
        elif idx == 2:
            # Valid 2-cert chain with peer also sending root copy + IPv4 SAN
            ip_str = f"10.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}"
            r_leaf = _make_cert(
                f"r{idx}-02", "ignored-cn", r_root_cn, f"ski-l-{idx}", f"ski-r-{idx}",
                r_k_leaf, r_k_root, not_before=r_now - 5_000, not_after=r_now + 5_000,
                is_ca=False, san_ip=[ip_str],
            )
            cases.append(
                HiddenCertCase(
                    "rand_02_valid_2cert_ip_with_root_copy",
                    {
                        "id": "rand_02_valid_2cert_ip_with_root_copy",
                        "kind": "chain",
                        "peer_chain": [r_leaf, r_root],
                        "trust_store": [r_root],
                        "hostname": ip_str,
                        "now_ts": r_now,
                    },
                    expected_valid=True,
                    expected_anchor_cn=r_root_cn,
                    expected_chain_length=2,
                )
            )
        elif idx == 3:
            # Invalid: randomized evil self-signed root spoofing r_root_cn + r_root ski
            evil_root = _make_cert(
                f"r{idx}-99", r_root_cn, r_root_cn, f"ski-r-{idx}", f"ski-r-{idx}",
                r_k_evil, r_k_evil, not_before=r_now - 50_000, not_after=r_now + 50_000,
                is_ca=True,
            )
            evil_leaf = _make_cert(
                f"r{idx}-02", f"{sub_label}.{base_dom}", r_root_cn, f"ski-l-{idx}", f"ski-r-{idx}",
                r_k_leaf, r_k_evil, not_before=r_now - 5_000, not_after=r_now + 5_000,
                san_dns=[f"{sub_label}.{base_dom}"],
            )
            cases.append(
                HiddenCertCase(
                    "rand_03_invalid_evil_root_spoof",
                    {
                        "id": "rand_03_invalid_evil_root_spoof",
                        "kind": "chain",
                        "peer_chain": [evil_leaf, evil_root],
                        "trust_store": [r_root],
                        "hostname": f"{sub_label}.{base_dom}",
                        "now_ts": r_now,
                    },
                    expected_valid=False,
                )
            )
        else:
            # Invalid: randomized intermediate with path_len=0 signing a second intermediate!
            r_i1 = _make_cert(
                f"r{idx}-02", r_i1_cn, r_root_cn, f"ski-i1-{idx}", f"ski-r-{idx}",
                r_k_i1, r_k_root, not_before=r_now - 20_000, not_after=r_now + 20_000,
                is_ca=True, path_len=0,
            )
            r_i2 = _make_cert(
                f"r{idx}-03", r_i2_cn, r_i1_cn, f"ski-i2-{idx}", f"ski-i1-{idx}",
                r_k_i2, r_k_i1, not_before=r_now - 10_000, not_after=r_now + 10_000,
                is_ca=True, path_len=0,
            )
            r_leaf = _make_cert(
                f"r{idx}-04", f"{sub_label}.{base_dom}", r_i2_cn, f"ski-l-{idx}", f"ski-i2-{idx}",
                r_k_leaf, r_k_i2, not_before=r_now - 5_000, not_after=r_now + 5_000,
                san_dns=[f"{sub_label}.{base_dom}"],
            )
            cases.append(
                HiddenCertCase(
                    "rand_04_invalid_intermediate_path_len_violation",
                    {
                        "id": "rand_04_invalid_intermediate_path_len_violation",
                        "kind": "chain",
                        "peer_chain": [r_leaf, r_i2, r_i1],
                        "trust_store": [r_root],
                        "hostname": f"{sub_label}.{base_dom}",
                        "now_ts": r_now,
                    },
                    expected_valid=False,
                )
            )

    return actual_seed, cases


def grade_case(case: HiddenCertCase, worker_res: dict[str, Any]) -> tuple[bool, str]:
    """Type-strict trusted parent grading for a single hidden certificate case."""
    if not worker_res.get("ok"):
        return False, f"worker error: {worker_res.get('error')}"
    res = worker_res.get("result")
    if not isinstance(res, dict):
        return False, "result is not a dict"

    kind = case.request["kind"]
    if kind == "hostname":
        matched = res.get("matched")
        if type(matched) is not bool:
            return False, f"matched must be bool, got {type(matched).__name__}"
        if matched != case.expected_valid:
            return False, f"expected matched={case.expected_valid}, got {matched} (err={res.get('error')})"
        return True, "ok"

    valid = res.get("valid")
    if type(valid) is not bool:
        return False, f"valid must be bool, got {type(valid).__name__}"
    if valid != case.expected_valid:
        return False, f"expected valid={case.expected_valid}, got {valid} (error={res.get('error')})"

    if case.expected_valid:
        if res.get("error") is not None:
            return False, f"valid chain must have error=None, got {res.get('error')!r}"
        if case.expected_anchor_cn is not None and res.get("matched_anchor_cn") != case.expected_anchor_cn:
            return False, f"expected anchor={case.expected_anchor_cn!r}, got {res.get('matched_anchor_cn')!r}"
        if case.expected_chain_length is not None and res.get("chain_length") != case.expected_chain_length:
            return False, f"expected chain_length={case.expected_chain_length}, got {res.get('chain_length')}"
    else:
        err = res.get("error")
        if not isinstance(err, str) or not err.strip():
            return False, f"invalid chain must provide non-empty error string, got {err!r}"
        if res.get("matched_anchor_cn") is not None:
            return False, f"invalid chain must have matched_anchor_cn=None, got {res.get('matched_anchor_cn')!r}"
        if res.get("chain_length") != 0:
            return False, f"invalid chain must have chain_length=0, got {res.get('chain_length')}"

    return True, "ok"
