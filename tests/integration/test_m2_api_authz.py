"""Integration tests for M2 API authz, cross-org 404 + audit, and project lifecycle.

Requires PostgreSQL 16 running via infra/docker-compose.yml.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from appready_api.app import create_app
from appready_api.auth.oidc import OIDCVerifier
from appready_api.config import Settings

PG_APP_URL = os.environ.get(
    "APPREADY_TEST_PG_APP_URL",
    "postgresql+asyncpg://appready_app:appready_app_dev@localhost:5432/appready",
)
PG_ADMIN_URL = os.environ.get(
    "APPREADY_TEST_PG_ADMIN_URL",
    "postgresql+asyncpg://appready_migrator:appready_migrator_dev@localhost:5432/appready",
)


@pytest.mark.asyncio
async def test_cross_org_returns_404_with_audit_event() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "k1"

    jwks_client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(200, json={"keys": [public_jwk]})
        )
    )
    verifier = OIDCVerifier(
        issuer="https://oidc.example.invalid",
        audience="appready-api",
        jwks_url="https://oidc.example.invalid/.well-known/jwks.json",
        http_client=jwks_client,
    )
    settings = Settings(
        app_env="test",
        engine_mode="real",
        database_url=PG_APP_URL,
        rulepack_path="/tmp/rulepack",
        storage_endpoint="http://localhost:9000",
        storage_access_key="minio",
        storage_secret_key="miniopass",
        oidc_issuer="https://oidc.example.invalid",
        oidc_audience="appready-api",
        oidc_jwks_url="https://oidc.example.invalid/.well-known/jwks.json",
        av_host="localhost",
        av_port=3310,
    )
    app = create_app(settings, verifier=verifier)

    now = datetime.now(UTC)
    uid_a = uuid.uuid4()
    uid_b = uuid.uuid4()
    tok_a = jwt.encode(
        {
            "sub": f"sub-{uid_a}",
            "email": f"a-{uid_a}@example.com",
            "iss": "https://oidc.example.invalid",
            "aud": "appready-api",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "k1"},
    )
    tok_b = jwt.encode(
        {
            "sub": f"sub-{uid_b}",
            "email": f"b-{uid_b}@example.com",
            "iss": "https://oidc.example.invalid",
            "aud": "appready-api",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "k1"},
    )

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        me_a_resp = await client.get("/api/v1/me", headers={"Authorization": f"Bearer {tok_a}"})
        org_a = me_a_resp.json()["organizations"][0]["org_id"]

        me_b_resp = await client.get("/api/v1/me", headers={"Authorization": f"Bearer {tok_b}"})
        org_b = me_b_resp.json()["organizations"][0]["org_id"]

        # User A creates a project in Org A
        proj_resp = await client.post(
            f"/api/v1/orgs/{org_a}/projects",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={
                "name": "SecretApp",
                "platforms": ["ANDROID"],
                "framework": "NATIVE",
                "category": "tools",
            },
        )
        assert proj_resp.status_code == 201
        proj_id = proj_resp.json()["id"]

        # User B tries to access Org A's project -> 404 (not 403!)
        leak_resp = await client.get(
            f"/api/v1/projects/{proj_id}?org_id={org_a}",
            headers={"Authorization": f"Bearer {tok_b}"},
        )
        assert leak_resp.status_code == 404
        assert leak_resp.json()["code"] == "authz.not_found"
        assert org_b != org_a

    # Verify audit event authz.denied was recorded
    admin_engine = create_async_engine(PG_ADMIN_URL)
    async with admin_engine.begin() as conn:
        cnt = (
            await conn.execute(
                text(
                    "SELECT count(*) FROM audit_events "
                    "WHERE org_id = :org_id AND action = 'authz.denied'"
                ),
                {"org_id": uuid.UUID(org_a)},
            )
        ).scalar_one()
        assert cnt >= 1
    await admin_engine.dispose()
    await jwks_client.aclose()
