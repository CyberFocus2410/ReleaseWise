"""Tests for FX-3 (OSV NOT_ASSESSED states), FX-4 (prod auth hardening), and FX-5 (OpenAPI)."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from appready_api.auth.oidc import OIDCVerifier
from appready_api.enums import (
    ArtifactTypeEnum,
    CheckResultEnum,
    NotAssessedReasonEnum,
    PlatformEnum,
)
from appready_api.errors import ProblemDetailError
from appready_rule_engine.executor import execute_rule
from appready_rule_engine.models import RuleEvalContext
from appready_rule_engine.registry import EVALUATOR_REGISTRY
from appready_rulepack.catalog import build_default_rules


def test_fx3_osv_rules_never_absent_or_default_passed() -> None:
    rules = {r.id: r for r in build_default_rules()}
    today = date(2026, 11, 28)

    for rid, plat, art in (
        ("RULE-AND-010", PlatformEnum.ANDROID, ArtifactTypeEnum.APK),
        ("RULE-IOS-012", PlatformEnum.IOS, ArtifactTypeEnum.IPA),
    ):
        rule = rules[rid]
        ev = EVALUATOR_REGISTRY[rule.evaluator_id]

        # Org disabled -> NOT_ASSESSED
        out_off = execute_rule(
            rule,
            RuleEvalContext(plat, art, {}, {"osv_lookup_enabled": False}, today),
            ev,
        )
        assert out_off.result is CheckResultEnum.NOT_ASSESSED
        assert "disabled" in out_off.summary.lower()

        # Org enabled, no versioned packages -> NOT_ASSESSED: INSUFFICIENT_IDENTIFIERS
        out_noid = execute_rule(
            rule,
            RuleEvalContext(plat, art, {"packages": []}, {"osv_lookup_enabled": True}, today),
            ev,
        )
        assert out_noid.result is CheckResultEnum.NOT_ASSESSED
        assert out_noid.reason_code is NotAssessedReasonEnum.INSUFFICIENT_IDENTIFIERS


@pytest.mark.asyncio
async def test_fx4_prod_rejects_dev_oidc_issuer() -> None:
    verifier = OIDCVerifier(
        issuer="http://127.0.0.1:9090",
        audience="appready-api",
        jwks_url="http://127.0.0.1:9090/.well-known/jwks.json",
        app_env="production",
    )
    with pytest.raises(ProblemDetailError) as exc_info:
        await verifier.verify_token("any.jwt.token")
    assert exc_info.value.status_code == 401
    assert exc_info.value.code == "auth.dev_issuer_forbidden"


def test_fx5_every_openapi_endpoint_accounted_for() -> None:
    spec_path = Path(__file__).resolve().parents[2] / "packages" / "contracts" / "openapi.json"
    spec = json.loads(spec_path.read_text("utf-8"))
    public_paths = {
        "/api/v1/health/live",
        "/api/v1/health/ready",
        "/api/v1/status",
        "/api/v1/metrics",
        "/api/v1/alerts",
        "/api/v1/auth/session",
        "/api/v1/auth/logout",
    }
    protected_paths = [p for p in spec["paths"] if p not in public_paths]
    assert len(protected_paths) >= 10
    for p in protected_paths:
        for method, op in spec["paths"][p].items():
            if method in {"get", "post", "put", "patch", "delete"}:
                param_names = {prm["name"] for prm in op.get("parameters", [])}
                assert "authorization" in param_names or "appready_session" in param_names, (
                    f"{method.upper()} {p} missing auth dependency!"
                )
