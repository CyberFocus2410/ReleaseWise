"""Tests for FT-2 (OSV client), FT-5 (verified-policy.yaml), and FT-1/FT-3."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import yaml

from appready_api.osv_client import OsvClient, OsvUnavailableError, PackageCoord
from appready_rulepack.catalog import build_default_rules


@pytest.mark.asyncio
async def test_ft2_osv_client_returns_vulns_caches_and_fails_typed() -> None:
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={"vulns": [{"id": "GHSA-test-1234", "summary": "Test vuln"}]},
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    osv = OsvClient(base_url="https://osv.local/v1", http_client=client)
    coord = PackageCoord(ecosystem="Maven", name="com.squareup.okhttp3:okhttp", version="3.12.0")

    v1 = await osv.query_package(coord)
    v2 = await osv.query_package(coord)
    assert len(v1) == 1 and v1[0].vuln_id == "GHSA-test-1234"
    assert v1 == v2
    assert calls == 1  # TTL cache hit
    await client.aclose()

    # Provider unreachable -> OsvUnavailableError
    err_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(503))
    )
    osv_err = OsvClient(base_url="https://osv.local/v1", http_client=err_client)
    with pytest.raises(OsvUnavailableError):
        await osv_err.query_package(coord)
    await err_client.aclose()


def test_ft5_verified_policy_yaml_and_blocked_rules() -> None:
    policy_path = (
        Path(__file__).resolve().parents[2]
        / "packages"
        / "rulepack"
        / "inputs"
        / "verified-policy.yaml"
    )
    data = yaml.safe_load(policy_path.read_text("utf-8"))
    rules = {r.id: r for r in build_default_rules()}

    # If any verified-policy entry is populated, it MUST include source_url and read_on date
    for key, rule_id in (
        ("rule_ios_009", "RULE-IOS-009"),
        ("rule_and_002", "RULE-AND-002"),
        ("rule_ios_004", "RULE-IOS-004"),
    ):
        entry = data[key]
        has_val = bool(
            entry.get("min_ios_version") or entry.get("effective_from") or entry.get("sdks")
        )
        if has_val:
            assert entry.get("source_url") and entry.get("read_on")
        else:
            assert rules[rule_id].status == "DRAFT_BLOCKED"
