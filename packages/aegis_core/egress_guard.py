"""Zero-Trust Outbound HTTP Egress, Cloud Metadata SSRF & DNS-Rebinding Guard.

Protects outbound OIDC JWKS, SOAP/REST ERP connectors, and webhook adapters against:
1. Non-HTTP(S) protocol smuggling (`file://`, `gopher://`, `ftp://`, `dict://`).
2. Cloud instance metadata theft (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`,
   `metadata.google.internal`).
3. Loopback / unspecified (`0.0.0.0`, `127.0.0.1`, `::1`) probing unless explicitly permitted.
4. DNS-rebinding attacks where an external hostname resolves to loopback or link-local IPs.
5. Embedded URL userinfo credentials (`https://user:secret@host`).
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Collection, Sequence
from urllib.parse import urlparse


class OutboundEgressBlockedError(PermissionError):
    """Raised when an outbound URL violates SSRF, scheme, allowlist, or DNS-rebinding policy."""


_FORBIDDEN_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)


def _check_ip_address(ip_str: str, *, allow_loopback: bool) -> None:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or str(addr) in ("100.100.100.200", "fd00:ec2::254")
    ):
        raise OutboundEgressBlockedError(
            f"Outbound SSRF guard blocked link-local/metadata/unspecified IP: {ip_str}"
        )
    if addr.is_loopback and not allow_loopback:
        raise OutboundEgressBlockedError(
            f"Outbound SSRF guard blocked loopback IP: {ip_str}"
        )


def validate_outbound_url(
    url: str,
    *,
    allow_loopback: bool = False,
    allowed_hosts: Collection[str] | None = None,
    resolve_dns: bool = False,
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate an outbound HTTP/HTTPS URL against SSRF, metadata, allowlist & DNS rebinding."""
    cleaned = url.strip()
    if not cleaned:
        raise OutboundEgressBlockedError("Outbound URL must not be empty")

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise OutboundEgressBlockedError(f"Unsupported outbound URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise OutboundEgressBlockedError("Embedded credentials in outbound URL are forbidden")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise OutboundEgressBlockedError("Outbound URL is missing a valid hostname")

    if host in _FORBIDDEN_METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        raise OutboundEgressBlockedError(f"Outbound SSRF guard blocked metadata host: {host!r}")

    if host == "localhost" and not allow_loopback:
        raise OutboundEgressBlockedError("Outbound SSRF guard blocked localhost")

    if allowed_hosts is not None:
        normalized_allow = {h.strip().lower().rstrip(".") for h in allowed_hosts}
        if host not in normalized_allow:
            raise OutboundEgressBlockedError(
                f"Host {host!r} is not in tenant outbound allowlist"
            )

    try:
        _check_ip_address(host, allow_loopback=allow_loopback)
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if not is_literal_ip and (resolve_dns or dns_resolver is not None):
        resolver = dns_resolver or _default_resolve_ips
        resolved_ips = resolver(host)
        if not resolved_ips:
            raise OutboundEgressBlockedError(f"DNS resolution returned zero records for {host!r}")
        for ip_item in resolved_ips:
            _check_ip_address(ip_item, allow_loopback=allow_loopback)

    return cleaned


def _default_resolve_ips(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise OutboundEgressBlockedError(f"DNS lookup failed for {host!r}: {exc}") from exc
    return sorted({str(item[4][0]) for item in infos if item[4]})
