"""OIDC JWT token verification abstraction (FR-AUTH-001, FR-AUTH-004, DEC-018)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
import jwt
from jwt import PyJWK

from appready_api.errors import ProblemDetailError


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified identity extracted from an OIDC access/ID token."""

    subject: str
    email: str


class OIDCVerifier:
    """Verifies Bearer JWTs against an OIDC issuer and JWKS endpoint."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str,
        app_env: str = "development",
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._issuer = issuer
        self._audience = audience
        self._jwks_url = jwks_url
        self._app_env = app_env
        self._http_client = http_client
        self._jwks_cache: dict[str, dict[str, Any]] = {}

    async def _fetch_jwks(self) -> dict[str, dict[str, Any]]:
        if self._http_client is not None:
            resp = await self._http_client.get(self._jwks_url, timeout=5.0)
        else:
            async with httpx.AsyncClient() as client:
                resp = await client.get(self._jwks_url, timeout=5.0)
        resp.raise_for_status()
        body = resp.json()
        keys = body.get("keys", [])
        return {str(k["kid"]): k for k in keys if "kid" in k}

    async def verify_token(self, token: str) -> AuthenticatedPrincipal:
        """Verify JWT signature, expiry, issuer, and audience. Raises 401 on any failure."""
        if self._app_env == "production" and (
            "127.0.0.1" in self._issuer or "localhost" in self._issuer
        ):
            raise ProblemDetailError(
                status_code=401,
                code="auth.dev_issuer_forbidden",
                title="Forbidden issuer",
                detail="Local dev OIDC issuer is forbidden in production.",
            )
        try:
            header = jwt.get_unverified_header(token)
            kid = str(header.get("kid") or "")
            if not kid:
                raise ProblemDetailError(
                    status_code=401,
                    code="auth.invalid_token",
                    title="Invalid token",
                    detail="Token header is missing key id (kid).",
                )

            if kid not in self._jwks_cache:
                self._jwks_cache = await self._fetch_jwks()

            jwk_dict = self._jwks_cache.get(kid)
            if jwk_dict is None:
                raise ProblemDetailError(
                    status_code=401,
                    code="auth.invalid_token",
                    title="Invalid token",
                    detail="Signing key not found in OIDC JWKS.",
                )

            signing_key = PyJWK.from_dict(jwk_dict).key
            claims: dict[str, Any] = jwt.decode(
                token,
                signing_key,
                algorithms=["RS256", "ES256", "EdDSA"],
                issuer=self._issuer,
                audience=self._audience,
                options={"require": ["exp", "sub", "iss", "aud"]},
            )
        except ProblemDetailError:
            raise
        except (jwt.PyJWTError, httpx.HTTPError, ValueError) as exc:
            raise ProblemDetailError(
                status_code=401,
                code="auth.unauthorized",
                title="Authentication failed",
                detail="Bearer token could not be verified.",
            ) from exc

        sub = str(claims["sub"])
        email = str(claims.get("email") or "")
        if not email:
            raise ProblemDetailError(
                status_code=401,
                code="auth.invalid_token",
                title="Invalid token",
                detail="Verified token is missing required email claim.",
            )
        return AuthenticatedPrincipal(subject=sub, email=email)
