"""Unit tests for M2 RBAC permission matrix, OIDC JWT verification, and OpenAPI contract."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from packages.contracts.export_openapi import build_openapi_dict

from appready_api.auth.oidc import OIDCVerifier
from appready_api.auth.rbac import Permission, has_permission, require_permission
from appready_api.enums import RoleEnum
from appready_api.errors import ProblemDetailError


def test_rbac_permission_matrix_matches_frd() -> None:
    # OWNER & ADMIN: all permissions
    for role in (RoleEnum.OWNER, RoleEnum.ADMIN):
        for perm in Permission:
            assert has_permission(role, perm)

    # MEMBER: create project, upload/scan, change finding status, view; no update/delete/org/export
    assert has_permission(RoleEnum.MEMBER, Permission.PROJECT_CREATE)
    assert has_permission(RoleEnum.MEMBER, Permission.BUILD_UPLOAD_OR_SCAN)
    assert has_permission(RoleEnum.MEMBER, Permission.FINDING_CHANGE_STATUS)
    assert has_permission(RoleEnum.MEMBER, Permission.VIEW_FINDINGS_AND_REPORTS)
    assert not has_permission(RoleEnum.MEMBER, Permission.PROJECT_UPDATE)
    assert not has_permission(RoleEnum.MEMBER, Permission.PROJECT_DELETE)
    assert not has_permission(RoleEnum.MEMBER, Permission.MANAGE_ORG_SETTINGS_AND_MEMBERS)
    assert not has_permission(RoleEnum.MEMBER, Permission.DELETE_ARTIFACTS_OR_EXPORT)

    # VIEWER: view only
    assert has_permission(RoleEnum.VIEWER, Permission.VIEW_FINDINGS_AND_REPORTS)
    for perm in Permission:
        if perm is not Permission.VIEW_FINDINGS_AND_REPORTS:
            assert not has_permission(RoleEnum.VIEWER, perm)

    with pytest.raises(ProblemDetailError) as exc_info:
        require_permission(RoleEnum.VIEWER, Permission.PROJECT_CREATE)
    assert exc_info.value.status_code == 403
    assert exc_info.value.code == "authz.forbidden"


@pytest.mark.asyncio
async def test_oidc_verifier_accepts_valid_and_rejects_bad_jwt() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "test-key-1"

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [public_jwk]})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = OIDCVerifier(
        issuer="https://oidc.example.invalid",
        audience="appready-api",
        jwks_url="https://oidc.example.invalid/.well-known/jwks.json",
        http_client=client,
    )

    now = datetime.now(UTC)
    valid_token = jwt.encode(
        {
            "sub": "user-123",
            "email": "dev@example.com",
            "iss": "https://oidc.example.invalid",
            "aud": "appready-api",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-key-1"},
    )
    principal = await verifier.verify_token(valid_token)
    assert principal.subject == "user-123"
    assert principal.email == "dev@example.com"

    # Expired token must fail with 401
    expired_token = jwt.encode(
        {
            "sub": "user-123",
            "email": "dev@example.com",
            "iss": "https://oidc.example.invalid",
            "aud": "appready-api",
            "exp": int((now - timedelta(minutes=10)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-key-1"},
    )
    with pytest.raises(ProblemDetailError) as exc_info:
        await verifier.verify_token(expired_token)
    assert exc_info.value.status_code == 401

    await client.aclose()


def test_openapi_contract_matches_committed_spec() -> None:
    spec_path = Path(__file__).resolve().parents[2] / "packages" / "contracts" / "openapi.json"
    assert spec_path.exists(), "packages/contracts/openapi.json must be committed"
    committed: dict[str, Any] = json.loads(spec_path.read_text(encoding="utf-8"))
    generated = build_openapi_dict()
    assert committed == generated
