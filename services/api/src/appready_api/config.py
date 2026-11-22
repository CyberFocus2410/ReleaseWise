"""Typed application configuration with zero silent defaults (rules.md B.2 NF-5).

Correctness-critical settings (app_env, engine_mode, database_url, rulepack_path,
storage_endpoint) have NO defaults. Missing or invalid configuration causes startup failure.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings validated at process startup."""

    model_config = SettingsConfigDict(env_prefix="APPREADY_", extra="forbid")

    app_env: Literal["development", "staging", "production", "test"]
    engine_mode: Literal["real"]
    database_url: str = Field(min_length=1)
    rulepack_path: str = Field(min_length=1)
    storage_endpoint: str = Field(min_length=1)
    storage_public_endpoint: str | None = None
    storage_access_key: str = Field(min_length=1)
    storage_secret_key: str = Field(min_length=1)
    oidc_issuer: str = Field(min_length=1)
    oidc_audience: str = Field(min_length=1)
    oidc_jwks_url: str = Field(min_length=1)
    av_host: str = Field(min_length=1)
    av_port: int = Field(ge=1, le=65535)

    @model_validator(mode="after")
    def _enforce_production_invariants(self) -> Settings:
        if self.app_env == "production":
            if self.engine_mode != "real":
                raise ValueError("APP_ENV=production requires engine_mode='real'")
            iss = self.oidc_issuer.lower()
            if not iss.startswith("https://") or "localhost" in iss or "127.0.0.1" in iss:
                raise ValueError(
                    "APP_ENV=production rejects non-HTTPS or localhost/dev oidc_issuer"
                )
        return self
