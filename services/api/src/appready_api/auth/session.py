"""Shared Bearer + HttpOnly Cookie + CSRF authentication dependency (FX-4)."""

from __future__ import annotations

from typing import Annotated

from fastapi import Cookie, Header, Request

from appready_api.auth.oidc import AuthenticatedPrincipal, OIDCVerifier
from appready_api.errors import ProblemDetailError


def extract_bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise ProblemDetailError(
            status_code=401,
            code="auth.unauthorized",
            title="Authentication required",
            detail="Missing or malformed Bearer authorization header.",
        )
    return authorization.removeprefix("Bearer ").strip()


async def get_authenticated_principal(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
    appready_session: Annotated[str | None, Cookie()] = None,
    appready_csrf: Annotated[str | None, Cookie()] = None,
    x_csrf_token: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
) -> AuthenticatedPrincipal:
    """Authenticate via Bearer header or HttpOnly cookie (with CSRF check on mutations)."""
    if authorization and authorization.startswith("Bearer "):
        token = extract_bearer_token(authorization)
    elif appready_session:
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and (
            not appready_csrf or not x_csrf_token or appready_csrf != x_csrf_token
        ):
            raise ProblemDetailError(
                status_code=403,
                code="auth.csrf_invalid",
                title="CSRF validation failed",
                detail="Missing or invalid X-CSRF-Token for cookie session.",
            )
        token = appready_session
    else:
        raise ProblemDetailError(
            status_code=401,
            code="auth.unauthorized",
            title="Authentication required",
            detail="Missing Bearer token or session cookie.",
        )
    oidc: OIDCVerifier = request.app.state.oidc_verifier
    return await oidc.verify_token(token)
