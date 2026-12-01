"""SSRF, DNS-rebinding, and credential-hygiene guards for remote MCP connectors."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "cookie",
        "set-cookie",
        "x-auth-token",
    }
)

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


class SSRFError(ValueError):
    """Raised when a remote MCP URL targets a disallowed scheme, host, or IP range."""


@dataclass(frozen=True)
class ResolvedEndpoint:
    """Validated remote URL pinned to a single resolved IP to prevent DNS rebinding."""

    original_url: str
    scheme: str
    host: str
    port: int
    pinned_ip: str
    pinned_url: str
    host_header: str


def is_disallowed_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is private, loopback, link-local, CGNAT, multicast, or reserved."""
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    return bool(isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK)


def validate_and_resolve_url(
    url: str,
    *,
    allow_private_network: bool = False,
) -> ResolvedEndpoint:
    """Validate an MCP HTTP/SSE URL, resolve DNS once, and pin the validated IP."""
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFError(f"Unsupported URL scheme '{parsed.scheme}'; only http/https are allowed.")
    if parsed.username or parsed.password:
        raise SSRFError("Embedded credentials in MCP server URLs are forbidden.")
    if not parsed.hostname:
        raise SSRFError("MCP server URL must include a valid hostname.")

    host = parsed.hostname
    default_port = 443 if scheme == "https" else 80
    try:
        port = parsed.port or default_port
    except ValueError as exc:
        raise SSRFError("Invalid port in MCP server URL.") from exc

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFError(f"Failed to resolve host '{host}': {exc}") from exc

    resolved_ips: list[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_raw = str(sockaddr[0])
        if "%" in ip_raw:
            ip_raw = ip_raw.split("%", 1)[0]
        if ip_raw not in resolved_ips:
            resolved_ips.append(ip_raw)

    if not resolved_ips:
        raise SSRFError(f"DNS lookup returned no addresses for '{host}'.")

    if not allow_private_network:
        for ip_str in resolved_ips:
            if is_disallowed_ip(ip_str):
                raise SSRFError(
                    f"Remote MCP host '{host}' resolved to disallowed IP '{ip_str}'."
                )

    pinned_ip = resolved_ips[0]
    ip_host_literal = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_netloc = f"{ip_host_literal}:{port}"
    host_header = host if port == default_port else f"{host}:{port}"
    pinned_url = urlunsplit(
        (scheme, pinned_netloc, parsed.path or "/", parsed.query, "")
    )
    return ResolvedEndpoint(
        original_url=url,
        scheme=scheme,
        host=host,
        port=port,
        pinned_ip=pinned_ip,
        pinned_url=pinned_url,
        host_header=host_header,
    )


def validate_same_origin(base_url: str, candidate_url: str) -> str:
    """Resolve *candidate_url* against *base_url* and enforce identical scheme, host, and port."""
    base = urlsplit(base_url)
    from urllib.parse import urljoin

    joined = urljoin(base_url, candidate_url)
    target = urlsplit(joined)
    base_port = base.port or (443 if base.scheme.lower() == "https" else 80)
    target_port = target.port or (443 if target.scheme.lower() == "https" else 80)
    if (
        target.scheme.lower() != base.scheme.lower()
        or (target.hostname or "").lower() != (base.hostname or "").lower()
        or target_port != base_port
    ):
        raise SSRFError("SSE endpoint URL must match the origin of the MCP server.")
    return joined


def redact_auth_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Return a copy of headers with sensitive credential values masked."""
    if not headers:
        return {}
    return {
        k: "[REDACTED]" if k.lower() in _SENSITIVE_HEADER_NAMES else v
        for k, v in headers.items()
    }


def scrub_secrets_from_text(text: str, auth_headers: Mapping[str, str] | None = None) -> str:
    """Scrub any known auth header values from error strings before logging or returning."""
    cleaned = text
    if auth_headers:
        for val in auth_headers.values():
            if val and len(val) >= 4:
                cleaned = cleaned.replace(val, "[REDACTED]")
    return cleaned
