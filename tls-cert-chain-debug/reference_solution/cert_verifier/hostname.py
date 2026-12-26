"""RFC 6125 / RFC 9525 TLS hostname, SAN precedence, wildcard, and IP verifier (REFERENCE)."""

from __future__ import annotations

import ipaddress
import re

from .x509_models import Certificate

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _try_parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _is_valid_dns_label(label: str) -> bool:
    return bool(_DNS_LABEL_RE.match(label))


def _match_dns_pattern(pattern: str, hostname: str) -> bool:
    """Strict RFC 6125 DNS matching with leftmost single-label wildcard rules."""
    if not pattern or not hostname:
        return False
    if pattern != pattern.strip() or hostname != hostname.strip():
        return False

    p = pattern.lower()
    h = hostname.lower()

    h_labels = h.split(".")
    p_labels = p.split(".")
    if any(not lbl or not _is_valid_dns_label(lbl) for lbl in h_labels):
        return False

    if "*" not in p:
        if any(not lbl or not _is_valid_dns_label(lbl) for lbl in p_labels):
            return False
        return p_labels == h_labels

    # Wildcard rules:
    # 1. Wildcard MUST be the entire leftmost label (`*`).
    # 2. No wildcards allowed in any other label.
    # 3. At least 2 non-wildcard labels after `*.` (reject `*.com` and `*`).
    # 4. Matches strictly ONE single leftmost label (not apex, not multi-level).
    if p_labels[0] != "*":
        return False
    if len(p_labels) < 3:
        return False
    if any("*" in lbl or not _is_valid_dns_label(lbl) for lbl in p_labels[1:]):
        return False
    if len(h_labels) != len(p_labels):
        return False
    return h_labels[1:] == p_labels[1:]


def verify_hostname(cert: Certificate, target: str) -> tuple[bool, str | None]:
    """Verify whether `cert` matches `target` under strict RFC 6125 / RFC 9525 rules."""
    if not isinstance(target, str) or not target or target != target.strip() or any(c.isspace() for c in target):
        return False, "invalid_hostname"

    # IP address targets MUST match normalized `san_ip` and NEVER DNS SANs or CN.
    target_ip = _try_parse_ip(target)
    if target_ip is not None:
        for raw_ip in cert.san_ip:
            if not isinstance(raw_ip, str):
                continue
            cand_ip = _try_parse_ip(raw_ip.strip())
            if cand_ip is not None and cand_ip == target_ip:
                return True, None
        return False, "ip_hostname_mismatch"

    # SAN precedence: if ANY SAN (DNS or IP) is present, subject_cn MUST be ignored.
    has_any_san = bool(cert.san_dns or cert.san_ip)
    if has_any_san:
        for dns_name in cert.san_dns:
            if isinstance(dns_name, str) and _match_dns_pattern(dns_name, target):
                return True, None
        return False, "san_hostname_mismatch"

    # Legacy fallback to subject_cn ONLY when both san_dns and san_ip are empty.
    if cert.subject_cn and _match_dns_pattern(cert.subject_cn, target):
        return True, None

    return False, "hostname_mismatch"
