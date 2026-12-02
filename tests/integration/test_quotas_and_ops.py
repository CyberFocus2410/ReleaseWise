"""Dedicated integration tests for rate limiting, org quotas, §7.5 alerts, and retention."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import boto3  # type: ignore[import-untyped]
import httpx
import jwt
import pytest
from botocore.exceptions import ClientError  # type: ignore[import-untyped]
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from appready_api.app import create_app
from appready_api.auth.oidc import OIDCVerifier
from appready_api.config import Settings
from appready_api.db.models import (
    Build,
    EngineHealth,
    JobQueue,
    Project,
    Rule,
    RulePack,
    Scan,
)
from appready_api.db.session import make_engine, make_session_factory
from appready_api.observability import (
    METRICS,
    RATE_LIMITER,
    run_scheduled_retention_job,
    verify_deletion_receipt,
)


def _db_url() -> str:
    return os.environ.get(
        "APPREADY_TEST_PG_URL",
        "postgresql+asyncpg://appready_migrator:appready_migrator_dev@localhost:15432/appready",
    )


def _make_settings() -> Settings:
    return Settings(
        app_env="test",
        engine_mode="real",
        database_url=_db_url(),
        rulepack_path="packages/rulepack/inputs/verified-policy.yaml",
        storage_endpoint=os.environ.get("APPREADY_STORAGE_ENDPOINT", "http://127.0.0.1:9000"),
        storage_access_key="appready_minio",
        storage_secret_key="appready_minio_dev",
        oidc_issuer="https://oidc.example.invalid",
        oidc_audience="appready-api",
        oidc_jwks_url="https://oidc.example.invalid/.well-known/jwks.json",
        av_host="127.0.0.1",
        av_port=3310,
    )


def _make_auth() -> tuple[OIDCVerifier, dict[str, str], httpx.AsyncClient]:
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
    return verifier, {"Authorization": f"Bearer {tok}"}, client


@pytest.mark.asyncio
async def test_rate_limit_429_and_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    METRICS.counters.clear()
    RATE_LIMITER._hits.clear()
    verifier, hdrs, jwks_client = _make_auth()
    app = create_app(settings=_make_settings(), verifier=verifier)
    monkeypatch.setenv("APPREADY_RATE_LIMIT_PER_MIN", "3")
    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
        ):
            r1 = await client.get("/api/v1/me", headers=hdrs)
            assert r1.status_code == 200
            assert r1.headers["X-RateLimit-Limit"] == "3"
            assert r1.headers["X-RateLimit-Remaining"] == "2"

            assert (await client.get("/api/v1/me", headers=hdrs)).status_code == 200
            assert (await client.get("/api/v1/me", headers=hdrs)).status_code == 200

            r4 = await client.get("/api/v1/me", headers=hdrs)
            assert r4.status_code == 429
            assert r4.json()["code"] == "rate_limit.exceeded"
            assert r4.headers["Retry-After"] == "60"
            assert r4.headers["X-RateLimit-Limit"] == "3"
            assert r4.headers["X-RateLimit-Remaining"] == "0"
    finally:
        await jwks_client.aclose()


@pytest.mark.asyncio
async def test_org_quotas_uploads_and_concurrency(monkeypatch: pytest.MonkeyPatch) -> None:
    METRICS.counters.clear()
    RATE_LIMITER._hits.clear()
    verifier, hdrs, jwks_client = _make_auth()
    app = create_app(settings=_make_settings(), verifier=verifier)
    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
        ):
            org_id = (await client.get("/api/v1/me", headers=hdrs)).json()["organizations"][0][
                "org_id"
            ]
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

            monkeypatch.setenv("APPREADY_QUOTA_UPLOADS_PER_DAY", "1")
            u1 = await client.post(
                f"/api/v1/projects/{pid}/uploads?org_id={org_id}",
                headers=hdrs,
                json={
                    "filename": "a.apk",
                    "platform": "ANDROID",
                    "artifact_type": "APK",
                    "size_bytes": 100,
                    "sha256": "a" * 64,
                },
            )
            assert u1.status_code == 201
            u2 = await client.post(
                f"/api/v1/projects/{pid}/uploads?org_id={org_id}",
                headers=hdrs,
                json={
                    "filename": "b.apk",
                    "platform": "ANDROID",
                    "artifact_type": "APK",
                    "size_bytes": 100,
                    "sha256": "b" * 64,
                },
            )
            assert u2.status_code == 429
            assert u2.json()["code"] == "quota.uploads_exceeded"

            eng = make_engine(_db_url())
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
            await eng.dispose()

            monkeypatch.setenv("APPREADY_QUOTA_CONCURRENT_SCANS", "1")
            s1 = await client.post(
                f"/api/v1/builds/{bid}/scans?org_id={org_id}", headers=hdrs, json={}
            )
            assert s1.status_code == 201
            s2 = await client.post(
                f"/api/v1/builds/{bid}/scans?org_id={org_id}", headers=hdrs, json={}
            )
            assert s2.status_code == 429
            assert s2.json()["code"] == "quota.concurrent_scans_exceeded"
    finally:
        await jwks_client.aclose()


@pytest.mark.asyncio
async def test_alerts_real_db_conditions_before_and_after() -> None:
    METRICS.counters.clear()
    RATE_LIMITER._hits.clear()
    verifier, hdrs, jwks_client = _make_auth()
    app = create_app(settings=_make_settings(), verifier=verifier)

    eng = make_engine(_db_url())
    fac = make_session_factory(eng)
    now = datetime.now(UTC)
    created_rule_pk_id = uuid.uuid4()
    created_scan_id = uuid.uuid4()
    created_job_ids = [uuid.uuid4() for _ in range(5)]
    canary_name = f"canary-test-{uuid.uuid4().hex[:8]}"

    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
        ):
            org_id = (await client.get("/api/v1/me", headers=hdrs)).json()["organizations"][0][
                "org_id"
            ]
            proj = (
                await client.post(
                    f"/api/v1/orgs/{org_id}/projects",
                    headers=hdrs,
                    json={
                        "name": "Alert Proj",
                        "platforms": ["ANDROID"],
                        "framework": "NATIVE",
                        "category": "Tools",
                    },
                )
            ).json()
            pid = uuid.UUID(proj["id"])
            oid = uuid.UUID(org_id)
            bid = uuid.uuid4()

            before_resp = await client.get("/api/v1/alerts")
            assert before_resp.status_code == 200
            before_names = {a["name"] for a in before_resp.json()}
            print("ALERTS_BEFORE:", json.dumps(before_resp.json()))

            async with fac() as s, s.begin():
                # Ensure a clean EngineHealth row fails -> canary_failure
                s.add(
                    EngineHealth(
                        engine=canary_name,
                        platform="ANDROID",
                        version="1.0.0",
                        status="FAIL",
                        last_canary_at=now,
                        details={"reason": "synthetic real-row canary failure"},
                    )
                )
                # Ensure RulePack exists and add stale active rule -> stale_rule
                rp = (
                    await s.execute(select(RulePack).where(RulePack.version == "2026.11.1"))
                ).scalar_one_or_none()
                if rp is None:
                    rp = RulePack(
                        id=uuid.uuid4(),
                        version="2026.11.1",
                        released_at=now,
                        verified_at=now,
                        signature="s",
                        signed_by="t",
                    )
                    s.add(rp)
                    await s.flush()
                s.add(
                    Rule(
                        pk_id=created_rule_pk_id,
                        id=f"RULE-TEST-{uuid.uuid4().hex[:6]}",
                        pack_id=rp.id,
                        version=1,
                        type="MANDATORY_TECHNICAL",
                        platform="ANDROID",
                        evaluator_id="test.stale",
                        severity_default="HIGH",
                        confidence_model="HIGH",
                        last_verified_at=(now - timedelta(days=90)).date(),
                        status="ACTIVE",
                    )
                )
                # Build + COMPLETE Scan with 0 check_results -> integrity_invariant_violation
                s.add(
                    Build(
                        id=bid,
                        org_id=oid,
                        project_id=pid,
                        platform="ANDROID",
                        artifact_type="APK",
                        object_key=f"{oid}/{pid}/{bid}/a.apk",
                        sha256="e" * 64,
                        size_bytes=123,
                        status="READY",
                    )
                )
                s.add(
                    Scan(
                        id=created_scan_id,
                        org_id=oid,
                        build_id=bid,
                        rule_pack_id=rp.id,
                        status="COMPLETE",
                        engine_versions={},
                        canary_snapshot={},
                    )
                )
                # 5 expired RUNNING jobs -> lease_expiry_spike
                for jid in created_job_ids:
                    s.add(
                        JobQueue(
                            id=jid,
                            org_id=oid,
                            job_type="SCAN",
                            payload={},
                            status="RUNNING",
                            lease_expires_at=now - timedelta(minutes=10),
                        )
                    )

            after_resp = await client.get("/api/v1/alerts")
            assert after_resp.status_code == 200
            after_names = {a["name"] for a in after_resp.json()}
            print("ALERTS_AFTER:", json.dumps(after_resp.json()))
            assert {
                "canary_failure",
                "integrity_invariant_violation",
                "lease_expiry_spike",
                "stale_rule",
            }.issubset(after_names)
            assert not {
                "canary_failure",
                "integrity_invariant_violation",
                "lease_expiry_spike",
                "stale_rule",
            }.issubset(before_names)
    finally:
        async with fac() as s, s.begin():
            await s.execute(delete(JobQueue).where(JobQueue.id.in_(created_job_ids)))
            await s.execute(delete(Scan).where(Scan.id == created_scan_id))
            await s.execute(delete(Rule).where(Rule.pk_id == created_rule_pk_id))
            await s.execute(delete(EngineHealth).where(EngineHealth.engine == canary_name))
            await s.execute(delete(Project).where(Project.id == pid)) if "pid" in locals() else None
        await eng.dispose()
        await jwks_client.aclose()


@pytest.mark.asyncio
async def test_scheduled_retention_deletes_s3_and_db_and_verifies_receipt() -> None:
    METRICS.counters.clear()
    RATE_LIMITER._hits.clear()
    verifier, hdrs, jwks_client = _make_auth()
    settings = _make_settings()
    app = create_app(settings=settings, verifier=verifier)

    s3 = boto3.client(
        "s3",
        endpoint_url=settings.storage_endpoint,
        aws_access_key_id=settings.storage_access_key,
        aws_secret_access_key=settings.storage_secret_key,
    )
    eng = make_engine(_db_url())
    fac = make_session_factory(eng)
    now = datetime.now(UTC)

    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
        ):
            org_id = (await client.get("/api/v1/me", headers=hdrs)).json()["organizations"][0][
                "org_id"
            ]
            proj = (
                await client.post(
                    f"/api/v1/orgs/{org_id}/projects",
                    headers=hdrs,
                    json={
                        "name": "Retention Proj",
                        "platforms": ["ANDROID"],
                        "framework": "NATIVE",
                        "category": "Tools",
                    },
                )
            ).json()
            pid = uuid.UUID(proj["id"])
            oid = uuid.UUID(org_id)
            expired_bid = uuid.uuid4()
            obj_key = f"{oid}/{pid}/{expired_bid}/expired.apk"

            s3.put_object(Bucket="appready-quarantine", Key=obj_key, Body=b"expired-apk-bytes")
            head_before = s3.head_object(Bucket="appready-quarantine", Key=obj_key)
            assert head_before["ResponseMetadata"]["HTTPStatusCode"] == 200

            async with fac() as s, s.begin():
                s.add(
                    Build(
                        id=expired_bid,
                        org_id=oid,
                        project_id=pid,
                        platform="ANDROID",
                        artifact_type="APK",
                        object_key=obj_key,
                        sha256="d" * 64,
                        size_bytes=17,
                        status="READY",
                        created_at=now - timedelta(days=400),
                    )
                )

            class _BotoDeleter:
                def delete_object(self, bucket: str, key: str) -> None:
                    s3.delete_object(Bucket=bucket, Key=key)

            receipts = await run_scheduled_retention_job(fac, _BotoDeleter(), now=now)
            mine = [r for r in receipts if r.org_id == oid]
            assert len(mine) == 1
            receipt = mine[0]
            assert receipt.db_rows_purged == 1
            assert receipt.object_hashes == ("d" * 64,)
            assert verify_deletion_receipt(receipt) is True

            # Verify DB row is gone
            async with fac() as s:
                row = (
                    await s.execute(select(Build).where(Build.id == expired_bid))
                ).scalar_one_or_none()
                assert row is None

            # Verify S3 object is gone
            with pytest.raises(ClientError) as exc_info:
                s3.head_object(Bucket="appready-quarantine", Key=obj_key)
            assert exc_info.value.response["Error"]["Code"] in {"404", "NoSuchKey"}
            print(
                f"RETENTION_VERIFIED receipt_id={receipt.receipt_id} "
                f"sha256={receipt.receipt_sha256} rows_purged={receipt.db_rows_purged}"
            )
    finally:
        await eng.dispose()
        await jwks_client.aclose()
