"""Public smoke tests for `tls-cert-chain-debug` (intentionally minimal)."""

from __future__ import annotations

import unittest

from cert_verifier import (
    Certificate,
    sign_p256_bytes,
    verify_certificate_chain,
    verify_hostname,
)
from cert_verifier.x509_models import public_key_from_private


def _make_signed_cert(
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
) -> Certificate:
    cert = Certificate(
        serial=serial,
        subject_cn=subject_cn,
        issuer_cn=issuer_cn,
        subject_key_id=ski,
        authority_key_id=aki,
        not_before=not_before,
        not_after=not_after,
        is_ca=is_ca,
        path_len_constraint=path_len,
        key_usage=key_usage or (["keyCertSign", "cRLSign"] if is_ca else ["digitalSignature"]),
        san_dns=san_dns or [],
        san_ip=san_ip or [],
        public_key_xy=public_key_from_private(subject_priv),
    )
    cert.signature_rs = sign_p256_bytes(issuer_priv, cert.canonical_tbs_bytes())
    return cert


class SmokeCertVerifierTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root_priv = 0x11112222333344445555666677778888
        self.leaf_priv = 0x88887777666655554444333322221111
        self.root = _make_signed_cert(
            serial="01",
            subject_cn="Smoke Root CA",
            issuer_cn="Smoke Root CA",
            ski="root-ski-1",
            aki="root-ski-1",
            subject_priv=self.root_priv,
            issuer_priv=self.root_priv,
            is_ca=True,
        )
        self.leaf = _make_signed_cert(
            serial="02",
            subject_cn="api.example.test",
            issuer_cn="Smoke Root CA",
            ski="leaf-ski-1",
            aki="root-ski-1",
            subject_priv=self.leaf_priv,
            issuer_priv=self.root_priv,
            is_ca=False,
            san_dns=["api.example.test", "*.example.test"],
        )

    def test_valid_exact_and_single_level_wildcard_hostname(self) -> None:
        ok1, err1 = verify_hostname(self.leaf, "api.example.test")
        ok2, err2 = verify_hostname(self.leaf, "app.example.test")
        self.assertTrue(ok1, err1)
        self.assertTrue(ok2, err2)

    def test_valid_simple_chain(self) -> None:
        res = verify_certificate_chain(
            peer_chain=[self.leaf],
            trust_store=[self.root],
            hostname="api.example.test",
            now_ts=1_750_000_000,
        )
        self.assertTrue(res["valid"], res)
        self.assertEqual(res["matched_anchor_cn"], "Smoke Root CA")


if __name__ == "__main__":
    unittest.main()
