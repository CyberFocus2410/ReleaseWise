"""SSRF-safe URL fetcher for privacy policy and listing URLs (T-06, FR-PRV-006)."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx

ResolverFn = Callable[[str, int], list[str]]

MAX_REDIRECTS = 3
MAX_BODY_BYTES = 512 * 1024


class SsrfBlockedError(Exception):
    """Raised when a URL targets a blocked scheme, IP range, or exceeds redirect limits."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def is_ip_blocked(ip_str: str) -> bool:
    """Return True if IP is private, loopback, link-local, multicast, or reserved."""
    addr = ipaddress.ip_address(ip_str)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def default_dns_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def validate_url_target(url: str, *, resolver: ResolverFn = default_dns_resolver) -> str:
    """Validate URL scheme and resolved IPs against SSRF rules. Returns pinned IP."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise SsrfBlockedError(f"Only HTTPS URLs are permitted (got {parsed.scheme or 'none'}).")
    if not parsed.hostname:
        raise SsrfBlockedError("URL is missing a hostname.")

    port = parsed.port or 443
    try:
        ips = resolver(parsed.hostname, port)
    except OSError as exc:
        raise SsrfBlockedError(f"DNS resolution failed: {exc}") from exc
    if not ips:
        raise SsrfBlockedError("DNS resolution returned no addresses.")

    for ip in ips:
        if is_ip_blocked(ip):
            raise SsrfBlockedError(f"Blocked non-public IP address: {ip}")
    return ips[0]


@dataclass(frozen=True)
class FetchResult:
    final_url: str
    status_code: int
    content_length: int


async def ssrf_safe_fetch(
    url: str,
    *,
    resolver: ResolverFn = default_dns_resolver,
    http_client: httpx.AsyncClient | None = None,
) -> FetchResult:
    """Fetch a URL with SSRF validation on every hop (max 3 redirects, no cookies)."""
    current_url = url
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(follow_redirects=False, timeout=5.0)
    try:
        for _ in range(MAX_REDIRECTS + 1):
            validate_url_target(current_url, resolver=resolver)
            resp = await client.get(current_url, headers={"User-Agent": "AppReady-LinkCheck/1.0"})
            if resp.is_redirect:
                loc = resp.headers.get("location")
                if not loc:
                    raise SsrfBlockedError("Redirect response missing Location header.")
                current_url = urljoin(current_url, loc)
                continue
            body = resp.content[:MAX_BODY_BYTES]
            return FetchResult(
                final_url=current_url,
                status_code=resp.status_code,
                content_length=len(body),
            )
        raise SsrfBlockedError(f"Exceeded maximum redirects ({MAX_REDIRECTS}).")
    finally:
        if own_client:
            await client.aclose()
