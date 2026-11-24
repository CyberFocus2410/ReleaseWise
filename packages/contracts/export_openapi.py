"""Export deterministic OpenAPI schema from FastAPI code (architecture.md §6)."""

from __future__ import annotations

import json
from pathlib import Path

from appready_api.app import create_app
from appready_api.config import Settings


def build_openapi_dict() -> dict[str, object]:
    """Instantiate FastAPI with dummy non-prod settings to extract OpenAPI JSON."""
    settings = Settings(
        app_env="test",
        engine_mode="real",
        database_url="postgresql+asyncpg://u:p@localhost/db",
        rulepack_path="/tmp/rulepack",
        storage_endpoint="http://localhost:9000",
        storage_access_key="minio",
        storage_secret_key="miniopass",
        oidc_issuer="https://auth.example.invalid",
        oidc_audience="appready-api",
        oidc_jwks_url="https://auth.example.invalid/.well-known/jwks.json",
        av_host="localhost",
        av_port=3310,
    )
    app = create_app(settings)
    return app.openapi()


def main() -> int:
    out_path = Path(__file__).resolve().parent / "openapi.json"
    schema = build_openapi_dict()
    out_path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
