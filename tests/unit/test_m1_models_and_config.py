"""Unit tests for M1 canonical enums, strict config (NF-5), and schema invariants."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from pydantic import ValidationError

from appready_api.config import Settings
from appready_api.db.base import Base
from appready_api.db.models import CheckResult
from appready_api.enums import (
    CheckResultEnum,
    ConfidenceEnum,
    EvidenceTypeEnum,
    FindingSourceEnum,
    FindingStatusEnum,
    RoleEnum,
    RuleTypeEnum,
    ScanStatusEnum,
    SeverityEnum,
)


def test_canonical_enums_match_prd() -> None:
    assert {e.value for e in CheckResultEnum} == {
        "PASSED",
        "FAILED",
        "NOT_ASSESSED",
        "NOT_APPLICABLE",
        "ERROR",
    }
    assert {e.value for e in ScanStatusEnum} == {
        "QUEUED",
        "VALIDATING",
        "RUNNING",
        "COMPLETE",
        "COMPLETE_WITH_GAPS",
        "FAILED",
        "CANCELLED",
    }
    assert {e.value for e in SeverityEnum} == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    assert {e.value for e in ConfidenceEnum} == {"DETERMINISTIC", "HIGH", "MEDIUM", "LOW"}
    assert {e.value for e in EvidenceTypeEnum} == {
        "STATIC",
        "DYNAMIC",
        "DECLARATION",
        "METADATA",
        "MANUAL",
        "EXTERNAL_TOOL",
    }
    assert {e.value for e in FindingStatusEnum} == {
        "OPEN",
        "ACCEPTED_RISK",
        "FIXED",
        "FALSE_POSITIVE",
        "NEEDS_REVIEW",
    }
    assert {e.value for e in RuleTypeEnum} == {
        "MANDATORY_TECHNICAL",
        "POLICY_GUIDANCE",
        "RECOMMENDATION",
        "MANUAL_CHECKLIST",
    }
    assert {e.value for e in RoleEnum} == {"OWNER", "ADMIN", "MEMBER", "VIEWER"}
    assert "AI" not in {e.value for e in FindingSourceEnum}


def test_config_refuses_missing_required_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "APPREADY_APP_ENV",
        "APPREADY_ENGINE_MODE",
        "APPREADY_DATABASE_URL",
        "APPREADY_RULEPACK_PATH",
        "APPREADY_STORAGE_ENDPOINT",
    ):
        monkeypatch.delenv(key, raising=False)

    with pytest.raises(ValidationError):
        Settings()  # type: ignore[call-arg]


def test_config_refuses_non_real_engine_mode() -> None:
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            engine_mode="mock",  # type: ignore[arg-type]
            database_url="postgresql+asyncpg://u:p@localhost/db",
            rulepack_path="/etc/appready/pack",
            storage_endpoint="http://localhost:9000",
            storage_access_key="minio",
            storage_secret_key="miniopass",
            oidc_issuer="https://auth.example.invalid",
            oidc_audience="appready-api",
            oidc_jwks_url="https://auth.example.invalid/.well-known/jwks.json",
            av_host="localhost",
            av_port=3310,
        )


def test_check_result_has_no_default() -> None:
    col = CheckResult.__table__.columns["result"]
    assert col.nullable is False
    assert col.default is None
    assert col.server_default is None


def test_every_tenant_table_has_rls_in_migration() -> None:
    mig_path = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "api"
        / "migrations"
        / "versions"
        / "0001_initial_schema.py"
    )
    spec = importlib.util.spec_from_file_location("mig_0001", mig_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    non_tenant_tables = {
        "organizations",
        "users",
        "rule_packs",
        "rules",
        "rule_sources",
        "engine_health",
        "alert_states",
    }
    expected_tenant = {name for name in Base.metadata.tables if name not in non_tenant_tables}
    assert set(mod.TENANT_TABLES) == expected_tenant
    for table_name in expected_tenant:
        table = Base.metadata.tables[table_name]
        assert "org_id" in table.columns
        assert table.columns["org_id"].nullable is False
