"""TLS hostname & SAN verification (BUGGY)."""

from __future__ import annotations

from .x509_models import Certificate


def _match_dns_pattern(pattern: str, hostname: str) -> bool:
    """Match a DNS pattern against a target hostname.

    NOTE: Contains wildcard bypass bugs!
    """
    p = pattern.lower()
    h = hostname.lower()
    if p == h:
        return True
    # BUG 1a: Naive endswith wildcard allows multi-level bypass (`*.example.com` matches
    # `a.b.example.com`), single-label wildcards (`*.com`), and partial-label wildcards.
    if p.startswith("*."):
        return h.endswith(p[1:])
    if "*" in p:
        prefix, _, suffix = p.partition("*")
        return h.startswith(prefix) and h.endswith(suffix)
    return False


def verify_hostname(cert: Certificate, target: str) -> tuple[bool, str | None]:
    """Verify whether `cert` is valid for TLS peer `target`.

    NOTE: Contains SAN precedence bypass and IP normalization bugs!
    """
    if not target:
        return False, "empty_hostname"

    # Check DNS SANs
    for dns_name in cert.san_dns:
        if _match_dns_pattern(dns_name, target):
            return True, None

    # Check IP SANs (BUG 1b: raw string comparison fails for IPv6 canonicalization,
    # and IP targets were also allowed to match san_dns/wildcards above!)
    for ip_entry in cert.san_ip:
        if ip_entry == target:
            return True, None

    # BUG 1c: Falls back to subject_cn EVEN WHEN san_dns or san_ip is non-empty!
    if cert.subject_cn and _match_dns_pattern(cert.subject_cn, target):
        return True, None

    return False, "hostname_mismatch"
