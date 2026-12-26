"""Pure-Python NIST P-256 (secp256r1) ECDSA and X.509 certificate data model."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

# NIST P-256 (secp256r1) domain parameters (FIPS 186-4 / SEC 2)
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
P256_G = (P256_GX, P256_GY)

Point = tuple[int, int] | None


def is_on_p256_curve(pt: Point) -> bool:
    """Return True iff `pt` is a valid non-infinity affine point on NIST P-256."""
    if pt is None:
        return False
    x, y = pt
    if not (isinstance(x, int) and isinstance(y, int)):
        return False
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def _point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if p1 == p2:
        lam = ((3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def _scalar_mul(k: int, pt: Point) -> Point:
    k = k % P256_N
    if k == 0 or pt is None:
        return None
    result: Point = None
    addend: Point = pt
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def public_key_from_private(priv_d: int) -> list[int]:
    """Derive uncompressed P-256 public key `[x, y]` from scalar `1 <= priv_d < N`."""
    if not (1 <= priv_d < P256_N):
        raise ValueError("private scalar out of range")
    pub = _scalar_mul(priv_d, P256_G)
    assert pub is not None
    return [pub[0], pub[1]]


def sign_p256_bytes(priv_d: int, message: bytes, nonce_k: int | None = None) -> list[int]:
    """Sign `message` with NIST P-256 ECDSA over SHA-256 (deterministic RFC 6979-style nonce if omitted)."""
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    if nonce_k is None:
        h = hashlib.sha256(priv_d.to_bytes(32, "big") + message).digest()
        nonce_k = (int.from_bytes(h, "big") % (P256_N - 1)) + 1
    r_pt = _scalar_mul(nonce_k, P256_G)
    assert r_pt is not None
    r = r_pt[0] % P256_N
    s = (pow(nonce_k, -1, P256_N) * (z + r * priv_d)) % P256_N
    if r == 0 or s == 0:
        raise ValueError("degenerate ECDSA nonce")
    return [r, s]


def verify_p256_signature(public_key_xy: list[int] | tuple[int, int], message: bytes, signature_rs: list[int] | tuple[int, int]) -> bool:
    """Verify a NIST P-256 ECDSA SHA-256 signature."""
    if len(public_key_xy) != 2 or len(signature_rs) != 2:
        return False
    qx, qy = int(public_key_xy[0]), int(public_key_xy[1])
    r, s = int(signature_rs[0]), int(signature_rs[1])
    if not is_on_p256_curve((qx, qy)):
        return False
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, P256_N)
    u1 = (z * w) % P256_N
    u2 = (r * w) % P256_N
    pt = _point_add(_scalar_mul(u1, P256_G), _scalar_mul(u2, (qx, qy)))
    if pt is None:
        return False
    return (pt[0] % P256_N) == r


@dataclass
class Certificate:
    """Structured X.509 v3 certificate representation with P-256 public key & signature."""

    serial: str
    subject_cn: str
    issuer_cn: str
    subject_key_id: str
    authority_key_id: str
    not_before: int
    not_after: int
    is_ca: bool = False
    path_len_constraint: int | None = None
    key_usage: list[str] = field(default_factory=lambda: ["digitalSignature"])
    san_dns: list[str] = field(default_factory=list)
    san_ip: list[str] = field(default_factory=list)
    public_key_xy: list[int] = field(default_factory=list)
    signature_rs: list[int] = field(default_factory=list)

    def tbs_dict(self) -> dict[str, Any]:
        return {
            "serial": self.serial,
            "subject_cn": self.subject_cn,
            "issuer_cn": self.issuer_cn,
            "subject_key_id": self.subject_key_id,
            "authority_key_id": self.authority_key_id,
            "not_before": int(self.not_before),
            "not_after": int(self.not_after),
            "is_ca": bool(self.is_ca),
            "path_len_constraint": self.path_len_constraint,
            "key_usage": list(self.key_usage),
            "san_dns": list(self.san_dns),
            "san_ip": list(self.san_ip),
            "public_key_xy": [int(self.public_key_xy[0]), int(self.public_key_xy[1])]
            if len(self.public_key_xy) == 2
            else [],
        }

    def canonical_tbs_bytes(self) -> bytes:
        return json.dumps(self.tbs_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        d = self.tbs_dict()
        d["signature_rs"] = (
            [int(self.signature_rs[0]), int(self.signature_rs[1])]
            if len(self.signature_rs) == 2
            else []
        )
        return d

    def fingerprint(self) -> str:
        raw = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Certificate":
        return cls(
            serial=str(data["serial"]),
            subject_cn=str(data["subject_cn"]),
            issuer_cn=str(data["issuer_cn"]),
            subject_key_id=str(data["subject_key_id"]),
            authority_key_id=str(data["authority_key_id"]),
            not_before=int(data["not_before"]),
            not_after=int(data["not_after"]),
            is_ca=bool(data.get("is_ca", False)),
            path_len_constraint=data.get("path_len_constraint"),
            key_usage=list(data.get("key_usage", [])),
            san_dns=list(data.get("san_dns", [])),
            san_ip=list(data.get("san_ip", [])),
            public_key_xy=[int(x) for x in data.get("public_key_xy", [])],
            signature_rs=[int(x) for x in data.get("signature_rs", [])],
        )


def verify_cert_signature(cert: Certificate, issuer: Certificate) -> bool:
    """Verify `cert`'s ECDSA P-256 signature against `issuer`'s public key."""
    return verify_p256_signature(
        issuer.public_key_xy,
        cert.canonical_tbs_bytes(),
        cert.signature_rs,
    )
