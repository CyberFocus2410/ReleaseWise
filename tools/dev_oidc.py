"""Dev-only local OIDC JWKS & token issuer for testing (DEC-018 dev container/process).

Issues real RS256 JWTs signed by an ephemeral RSA keypair and serves /.well-known/jwks.json.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta

import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC_JWK = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(PRIVATE_KEY.public_key()))
PUBLIC_JWK["kid"] = "dev-oidc-key-1"
PUBLIC_JWK["use"] = "sig"
PUBLIC_JWK["alg"] = "RS256"

ISSUER = "http://127.0.0.1:9090"
AUDIENCE = "appready-api"

app = FastAPI(title="AppReady Dev OIDC")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class TokenRequest(BaseModel):
    email: str = "dev@appready.local"
    subject: str = "dev-user-1"


@app.get("/.well-known/jwks.json")
def jwks() -> dict[str, object]:
    return {"keys": [PUBLIC_JWK]}


@app.post("/token")
def issue_token(body: TokenRequest) -> dict[str, str]:
    now = datetime.now(UTC)
    token = jwt.encode(
        {
            "sub": body.subject,
            "email": body.email,
            "iss": ISSUER,
            "aud": AUDIENCE,
            "exp": int((now + timedelta(hours=12)).timestamp()),
        },
        PRIVATE_KEY,
        algorithm="RS256",
        headers={"kid": "dev-oidc-key-1"},
    )
    return {"access_token": token, "token_type": "Bearer"}


if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("DEV_OIDC_HOST", "127.0.0.1"), port=9090)
