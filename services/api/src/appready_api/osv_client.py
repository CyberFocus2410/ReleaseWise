"""OSV vulnerability lookup client (FT-2, RULE-AND-010, RULE-IOS-012, DEC-020).

Runs in the API process only (workers have no egress). Sends only package coordinates.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import httpx


class OsvUnavailableError(Exception):
    """Raised when OSV API is unreachable or returns an error."""


@dataclass(frozen=True)
class PackageCoord:
    ecosystem: str
    name: str
    version: str


@dataclass(frozen=True)
class OsvVuln:
    vuln_id: str
    package: str
    version: str
    summary: str


class OsvClient:
    """TTL-cached, rate-limited OSV query client."""

    def __init__(
        self,
        *,
        base_url: str = "https://api.osv.dev/v1",
        ttl_seconds: float = 3600.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._ttl = ttl_seconds
        self._http_client = http_client
        self._cache: dict[tuple[str, str, str], tuple[float, list[OsvVuln]]] = {}

    async def query_package(self, coord: PackageCoord) -> list[OsvVuln]:
        key = (coord.ecosystem, coord.name, coord.version)
        now = time.monotonic()
        cached = self._cache.get(key)
        if cached and (now - cached[0]) < self._ttl:
            return cached[1]

        payload = {
            "version": coord.version,
            "package": {"name": coord.name, "ecosystem": coord.ecosystem},
        }
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                if self._http_client is not None:
                    resp = await self._http_client.post(
                        f"{self._base_url}/query", json=payload, timeout=5.0
                    )
                else:
                    async with httpx.AsyncClient() as client:
                        resp = await client.post(
                            f"{self._base_url}/query", json=payload, timeout=5.0
                        )
                if resp.status_code == 429 and attempt == 0:
                    await asyncio.sleep(0.2)
                    continue
                resp.raise_for_status()
                body = resp.json()
                vulns = [
                    OsvVuln(
                        vuln_id=str(v.get("id", "OSV-UNKNOWN")),
                        package=coord.name,
                        version=coord.version,
                        summary=str(v.get("summary", ""))[:200],
                    )
                    for v in body.get("vulns", [])
                ]
                self._cache[key] = (now, vulns)
                return vulns
            except (httpx.HTTPError, ValueError) as exc:
                last_exc = exc
        raise OsvUnavailableError(f"OSV lookup failed: {last_exc}") from last_exc
