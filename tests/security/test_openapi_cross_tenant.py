"""Security test: every OpenAPI endpoint enforces auth and cross-tenant isolation (FX-5)."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from appready_api.app import create_app
from appready_api.auth.oidc import OIDCVerifier
from appready_api.config import Settings

PG_APP_URL = os.environ.get(
    "APPREADY_TEST_PG_APP_URL",
    "postgresql+asyncpg://appready_app:appready_app_dev@localhost:15432/appready",
)

PUBLIC_PATHS = {
    "/api/v1/health/live",
    "/api/v1/health/ready",
    "/api/v1/status",
    "/api/v1/metrics",
    "/api/v1/alerts",
    "/api/v1/auth/session",
    "/api/v1/auth/logout",
}


@pytest.mark.asyncio
async def test_every_openapi_endpoint_rejects_unauthenticated_and_cross_tenant() -> None:
    spec_path = Path(__file__).resolve().parents[2] / "packages" / "contracts" / "openapi.json"
    spec = json.loads(spec_path.read_text("utf-8"))

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "sec-k1"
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
        storage_endpoint="http://127.0.0.1:9000",
        storage_access_key="appready_minio",
        storage_secret_key="appready_minio_dev",
        oidc_issuer="https://oidc.example.invalid",
        oidc_audience="appready-api",
        oidc_jwks_url="https://oidc.example.invalid/.well-known/jwks.json",
        av_host="127.0.0.1",
        av_port=3310,
    )
    app = create_app(settings, verifier=verifier)

    now = datetime.now(UTC)
    tok_a = jwt.encode(
        {
            "sub": f"sec-a-{uuid.uuid4()}",
            "email": f"sec-a-{uuid.uuid4()}@example.com",
            "iss": "https://oidc.example.invalid",
            "aud": "appready-api",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "sec-k1"},
    )
    tok_b = jwt.encode(
        {
            "sub": f"sec-b-{uuid.uuid4()}",
            "email": f"sec-b-{uuid.uuid4()}@example.com",
            "iss": "https://oidc.example.invalid",
            "aud": "appready-api",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "sec-k1"},
    )
    foreign_id = str(uuid.uuid4())

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        me_a = await client.get("/api/v1/me", headers={"Authorization": f"Bearer {tok_a}"})
        assert me_a.status_code == 200
        foreign_org = me_a.json()["organizations"][0]["org_id"]
        # Ensure user B exists
        me_b = await client.get("/api/v1/me", headers={"Authorization": f"Bearer {tok_b}"})
        assert me_b.status_code == 200

        for path_tmpl, ops in spec["paths"].items():
            if path_tmpl in PUBLIC_PATHS:
                continue
            url = (
                path_tmpl.replace("{org_id}", foreign_org)
                .replace("{project_id}", foreign_id)
                .replace("{build_id}", foreign_id)
                .replace("{scan_id}", foreign_id)
                .replace("{finding_id}", foreign_id)
            )
            for method in ops:
                if method not in {"get", "post", "put", "patch", "delete"}:
                    continue
                # 1. Unauthenticated -> 401
                unauth = await client.request(method.upper(), url)
                assert unauth.status_code in (401, 422), (
                    f"{method} {path_tmpl} -> {unauth.status_code}"
                )

                # 2. Cross-tenant org_id -> 404 (not 200/403)
                if "{org_id}" in path_tmpl or "org_id" in json.dumps(ops[method]):
                    q_url = url if "{org_id}" in path_tmpl else f"{url}?org_id={foreign_org}"
                    cross = await client.request(
                        method.upper(),
                        q_url,
                        headers={"Authorization": f"Bearer {tok_b}"},
                    )
                    assert cross.status_code in (404, 422), (
                        f"Cross-tenant {method} {path_tmpl} returned {cross.status_code}"
                    )

    await jwks_client.aclose()
