"""Tests for §7.5 alerts, retention deletion receipts, rate limiting, and per-org quotas."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from appready_api.app import create_app
from appready_api.auth.oidc import OIDCVerifier
from appready_api.config import Settings
from appready_api.db.models import Build, EngineHealth, RulePack
from appready_api.db.session import make_engine, make_session_factory
from appready_api.observability import METRICS, RATE_LIMITER, run_retention_sweep


def _make_auth() -> tuple[OIDCVerifier, dict[str, str]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = "q-k1"
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"keys": [pub_jwk]}))
    )
    verifier = OIDCVerifier(
        issuer="https://oidc.example.invalid",
        audience="appready-api",
        jwks_url="https://oidc.example.invalid/.well-known/jwks.json",
        http_client=client,
    )
    tok = jwt.encode(
        {
            "sub": f"q-{uuid.uuid4()}",
            "email": f"q-{uuid.uuid4()}@example.com",
            "iss": "https://oidc.example.invalid",
            "aud": "appready-api",
            "exp": int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
        },
        priv,
        algorithm="RS256",
        headers={"kid": "q-k1"},
    )
    return verifier, {"Authorization": f"Bearer {tok}"}


@pytest.mark.asyncio
async def test_alerts_retention_and_org_quotas(monkeypatch: pytest.MonkeyPatch) -> None:
    METRICS.counters.clear()
    RATE_LIMITER._hits.clear()
    db_url = os.environ.get(
        "APPREADY_TEST_PG_URL",
        "postgresql+asyncpg://appready_migrator:appready_migrator_dev@localhost:15432/appready",
    )
    verifier, hdrs = _make_auth()
    settings = Settings(
        app_env="test",
        engine_mode="real",
        database_url=db_url,
        rulepack_path="packages/rulepack/inputs/verified-policy.yaml",
        storage_endpoint="http://localhost:9000",
        storage_access_key="appready_minio",
        storage_secret_key="appready_minio_dev",
        oidc_issuer="https://oidc.example.invalid",
        oidc_audience="appready-api",
        oidc_jwks_url="https://oidc.example.invalid/.well-known/jwks.json",
        av_host="127.0.0.1",
        av_port=3310,
    )
    app = create_app(settings=settings, verifier=verifier)

    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        # 1. Trigger all 4 §7.5 alerts and verify /api/v1/alerts + /api/v1/metrics
        METRICS.inc("appready_canary_failures_total", 'platform="ANDROID"')
        METRICS.inc("appready_integrity_violations_total")
        METRICS.inc("appready_lease_expiries_total", amount=5)
        METRICS.inc("appready_stale_rules_total")
        alerts_resp = await client.get("/api/v1/alerts")
        assert alerts_resp.status_code == 200
        names = {a["name"] for a in alerts_resp.json()}
        assert names == {
            "canary_failure",
            "integrity_invariant_violation",
            "lease_expiry_spike",
            "stale_rule",
        }
        metrics_resp = await client.get("/api/v1/metrics")
        assert metrics_resp.status_code == 200
        assert "appready_canary_failures_total" in metrics_resp.text

        # 2. Per-org uploads/day quota (limit=1) and concurrent_scans quota (limit=1)
        monkeypatch.setenv("APPREADY_QUOTA_UPLOADS_PER_DAY", "1")
        monkeypatch.setenv("APPREADY_QUOTA_CONCURRENT_SCANS", "1")
        me = (await client.get("/api/v1/me", headers=hdrs)).json()
        org_id = me["organizations"][0]["org_id"]
        proj = (
            await client.post(
                f"/api/v1/orgs/{org_id}/projects",
                headers=hdrs,
                json={
                    "name": "Quota Proj",
                    "platforms": ["ANDROID"],
                    "framework": "NATIVE",
                    "category": "Tools",
                },
            )
        ).json()
        pid = proj["id"]

        u1 = await client.post(
            f"/api/v1/projects/{pid}/uploads?org_id={org_id}",
            headers=hdrs,
            json={"filename": "app1.apk", "sha256": "a" * 64, "size_bytes": 1024},
        )
        assert u1.status_code == 201
        u2 = await client.post(
            f"/api/v1/projects/{pid}/uploads?org_id={org_id}",
            headers=hdrs,
            json={"filename": "app2.apk", "sha256": "b" * 64, "size_bytes": 1024},
        )
        assert u2.status_code == 429
        assert u2.json()["code"] == "quota.uploads_exceeded"

        # Seed READY build, RulePack, fresh EngineHealth -> start 1st scan (201), 2nd scan -> 429
        eng = make_engine(db_url)
        fac = make_session_factory(eng)
        now = datetime.now(UTC)
        bid = uuid.uuid4()
        async with fac() as s, s.begin():
            if (
                await s.execute(select(RulePack).where(RulePack.version == "2026.11.1"))
            ).scalar_one_or_none() is None:
                s.add(
                    RulePack(
                        id=uuid.uuid4(),
                        version="2026.11.1",
                        released_at=now,
                        verified_at=now,
                        signature="s",
                        signed_by="t",
                    )
                )
            for ename, pname in (("own-android", "ANDROID"), ("sandbox-egress", "CROSS")):
                eh = (
                    await s.execute(select(EngineHealth).where(EngineHealth.engine == ename))
                ).scalar_one_or_none()
                if eh is None:
                    s.add(
                        EngineHealth(
                            engine=ename,
                            platform=pname,
                            version="1.0.0",
                            status="PASS",
                            last_canary_at=now,
                            details={},
                        )
                    )
                else:
                    eh.status = "PASS"
                    eh.last_canary_at = now
            s.add(
                Build(
                    id=bid,
                    org_id=uuid.UUID(org_id),
                    project_id=uuid.UUID(pid),
                    platform="ANDROID",
                    artifact_type="APK",
                    object_key=f"{org_id}/{pid}/{bid}/a.apk",
                    sha256="c" * 64,
                    size_bytes=100,
                    status="READY",
                )
            )

        s1 = await client.post(f"/api/v1/builds/{bid}/scans?org_id={org_id}", headers=hdrs, json={})
        assert s1.status_code == 201
        s2 = await client.post(f"/api/v1/builds/{bid}/scans?org_id={org_id}", headers=hdrs, json={})
        assert s2.status_code == 429
        assert s2.json()["code"] == "quota.concurrent_scans_exceeded"

        # 3. Retention sweep + DeletionReceipt
        deleted_objs: list[tuple[str, str]] = []

        class _FakeDel:
            def delete_object(self, bucket: str, key: str) -> None:
                deleted_objs.append((bucket, key))

        async with fac() as s, s.begin():
            exp_id = uuid.uuid4()
            s.add(
                Build(
                    id=exp_id,
                    org_id=uuid.UUID(org_id),
                    project_id=uuid.UUID(pid),
                    platform="ANDROID",
                    artifact_type="APK",
                    object_key=f"{org_id}/expired.apk",
                    sha256="d" * 64,
                    size_bytes=100,
                    status="READY",
                    created_at=now - timedelta(days=400),
                )
            )
        async with fac() as s, s.begin():
            receipts = await run_retention_sweep(s, _FakeDel(), now=now)
        assert any(r.db_rows_purged >= 1 and len(r.receipt_sha256) == 64 for r in receipts)
        assert any(k.endswith("expired.apk") for _, k in deleted_objs)

        # 4. Rate limiting (limit=2/min)
        RATE_LIMITER._hits.clear()
        monkeypatch.setenv("APPREADY_RATE_LIMIT_PER_MIN", "2")
        assert (await client.get("/api/v1/status")).status_code == 200
        assert (await client.get("/api/v1/status")).status_code == 200
        rl = await client.get("/api/v1/status")
        assert rl.status_code == 429
        assert rl.json()["code"] == "rate_limit.exceeded"
