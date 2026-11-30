"""Unit tests for M5 rule engine total-function guarantees, pack signing, and readiness."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from appready_api.enums import (
    ArtifactTypeEnum,
    CheckResultEnum,
    ErrorCodeEnum,
    NotAssessedReasonEnum,
    PlatformEnum,
)
from appready_api.readiness import evaluate_readiness
from appready_rule_engine.executor import EvaluatorContractError, execute_rule
from appready_rule_engine.models import CheckOutcome, RuleDefinition, RuleEvalContext
from appready_rulepack.pack import (
    RulePackError,
    build_and_sign_pack,
    load_and_verify_pack,
    write_signed_pack,
)


def _sample_rule(**overrides: object) -> RuleDefinition:
    base: dict[str, object] = {
        "id": "RULE-AND-001",
        "version": 1,
        "title": "Target API level meets Google Play requirement",
        "type": "MANDATORY_TECHNICAL",
        "platform": "ANDROID",
        "category": "BUILD",
        "status": "ACTIVE",
        "evaluator_id": "android.target_sdk",
        "detection": "DETERMINISTIC",
        "requires": ["android.manifest"],
        "applicability": {"stores": ["GOOGLE_PLAY"], "artifact_types": ["APK", "AAB"]},
        "effective_from": "2026-08-31",
        "severity_default": "HIGH",
        "confidence_model": "DETERMINISTIC",
        "sources": [
            {
                "url": "https://developer.android.com/google/play/requirements/target-sdk",
                "section": "Requirements",
                "retrieved_at": "2026-11-28",
            }
        ],
        "last_verified_at": "2026-11-28",
        "verification_sla_days": 90,
        "limitations": "Manifest only.",
        "remediation": {"steps": ["Raise targetSdkVersion."], "verify": ["Re-scan."]},
        "fixtures": {
            "positive": "fx/pos.apk",
            "negative": "fx/neg.apk",
            "edge": ["fx/edge.apk"],
        },
        "expected": {"positive": "FAILED", "negative": "PASSED"},
        "owner": "rules-team",
    }
    base.update(overrides)
    return RuleDefinition.model_validate(base)


def test_executor_converts_exceptions_timeouts_and_missing_inputs() -> None:
    rule = _sample_rule()
    ctx = RuleEvalContext(
        platform=PlatformEnum.ANDROID,
        artifact_type=ArtifactTypeEnum.APK,
        evidence={"android.manifest": {"targetSdkVersion": 36}},
        today=date(2026, 11, 28),
    )

    # Missing input -> NOT_ASSESSED: INPUT_MISSING
    missing_ctx = RuleEvalContext(
        platform=PlatformEnum.ANDROID,
        artifact_type=ArtifactTypeEnum.APK,
        evidence={},
        today=date(2026, 11, 28),
    )
    res_missing = execute_rule(
        rule, missing_ctx, lambda _r, _c: CheckOutcome(CheckResultEnum.PASSED, "ok")
    )
    assert res_missing.result is CheckResultEnum.NOT_ASSESSED
    assert res_missing.reason_code is NotAssessedReasonEnum.INPUT_MISSING

    # Future effective date -> NOT_ASSESSED: RULE_NOT_YET_EFFECTIVE
    early_ctx = RuleEvalContext(
        platform=PlatformEnum.ANDROID,
        artifact_type=ArtifactTypeEnum.APK,
        evidence={"android.manifest": {"targetSdkVersion": 35}},
        today=date(2026, 1, 1),
    )
    res_early = execute_rule(
        rule, early_ctx, lambda _r, _c: CheckOutcome(CheckResultEnum.FAILED, "fail")
    )
    assert res_early.result is CheckResultEnum.NOT_ASSESSED
    assert res_early.reason_code is NotAssessedReasonEnum.RULE_NOT_YET_EFFECTIVE

    # Timeout -> ERROR: ENGINE_TIMEOUT
    def _timeout(_r: RuleDefinition, _c: RuleEvalContext) -> CheckOutcome:
        raise TimeoutError("boom")

    res_to = execute_rule(rule, ctx, _timeout)
    assert res_to.result is CheckResultEnum.ERROR
    assert res_to.error_code is ErrorCodeEnum.ENGINE_TIMEOUT

    # Exception -> ERROR: RULE_EVAL_EXCEPTION
    def _crash(_r: RuleDefinition, _c: RuleEvalContext) -> CheckOutcome:
        raise RuntimeError("bad input")

    res_err = execute_rule(rule, ctx, _crash)
    assert res_err.result is CheckResultEnum.ERROR
    assert res_err.error_code is ErrorCodeEnum.RULE_EVAL_EXCEPTION

    # Sabotage: evaluator returning None fails strict contract
    def _none_eval(_r: RuleDefinition, _c: RuleEvalContext) -> CheckOutcome:
        return None  # type: ignore[return-value]

    with pytest.raises(EvaluatorContractError):
        execute_rule(rule, ctx, _none_eval, strict_contract=True)


def test_draft_blocked_rule_never_executes() -> None:
    rule = _sample_rule(id="RULE-IOS-009", status="DRAFT_BLOCKED")
    ctx = RuleEvalContext(
        platform=PlatformEnum.IOS,
        artifact_type=ArtifactTypeEnum.IPA,
        evidence={"android.manifest": {}},
    )
    called = False

    def _ev(_r: RuleDefinition, _c: RuleEvalContext) -> CheckOutcome:
        nonlocal called
        called = True
        return CheckOutcome(CheckResultEnum.FAILED, "should not run")

    res = execute_rule(rule, ctx, _ev)
    assert not called
    assert res.result is CheckResultEnum.NOT_APPLICABLE


def test_pack_builder_rejects_missing_source_and_refuses_tampered_pack(tmp_path: Path) -> None:
    # Missing source rejected
    with pytest.raises(ValidationError):
        _sample_rule(sources=[])

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "RULE-AND-001.yaml").write_text(
        """
id: RULE-AND-001
version: 1
title: Target API level meets Google Play requirement
type: MANDATORY_TECHNICAL
platform: ANDROID
category: BUILD
status: ACTIVE
evaluator_id: android.target_sdk
detection: DETERMINISTIC
requires: [android.manifest]
applicability:
  stores: [GOOGLE_PLAY]
  artifact_types: [APK, AAB]
effective_from: 2026-08-31
severity_default: HIGH
confidence_model: DETERMINISTIC
sources:
  - url: https://developer.android.com/google/play/requirements/target-sdk
    section: Requirements
    retrieved_at: 2026-11-28
last_verified_at: 2026-11-28
verification_sla_days: 90
limitations: Manifest only.
remediation:
  steps: [Raise targetSdkVersion]
  verify: [Re-scan]
fixtures:
  positive: fx/pos.apk
  negative: fx/neg.apk
  edge: [fx/edge.apk]
expected:
  positive: FAILED
  negative: PASSED
owner: rules-team
""",
        encoding="utf-8",
    )

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    signed = build_and_sign_pack(
        version="2026.11.1",
        released_at="2026-11-28T00:00:00Z",
        rules_dir=rules_dir,
        tables={},
        private_key=priv,
        signed_by="ci-signer",
    )
    pack_path = tmp_path / "pack.json"
    write_signed_pack(signed, pack_path)

    loaded = load_and_verify_pack(pack_path, pub)
    assert loaded.manifest.version == "2026.11.1"

    # Sabotage: tamper with pack contents -> refused
    tampered = pack_path.read_text("utf-8").replace("2026.11.1", "2026.11.9")
    pack_path.write_text(tampered, encoding="utf-8")
    with pytest.raises(RulePackError):
        load_and_verify_pack(pack_path, pub)


def test_readiness_gate_platform_granular() -> None:
    now = datetime.now(UTC)
    report = evaluate_readiness(
        db_ok=True,
        storage_ok=True,
        sandbox_ok=True,
        rulepack_ok=True,
        android_canary_status="FAIL",
        android_canary_at=now,
        ios_canary_status="PASS",
        ios_canary_at=now - timedelta(minutes=5),
        now=now,
    )
    assert not report.ready
    assert not report.platforms[PlatformEnum.ANDROID].available
    assert report.platforms[PlatformEnum.IOS].available
    assert "canary:ANDROID" in report.failing_components


def test_pack_rejects_duplicate_or_mismatched_fixtures() -> None:
    from appready_rulepack.catalog import build_default_rules
    from appready_rulepack.pack import validate_rule_fixtures

    for rule in build_default_rules():
        validate_rule_fixtures(rule)

    dup = _sample_rule(
        fixtures={
            "positive": "fixtures/m3/valid_minimal.apk",
            "negative": "fixtures/m3/valid_minimal.apk",
            "edge": ["fixtures/m3/valid_minimal.apk"],
        }
    )
    with pytest.raises(RulePackError, match="3 distinct"):
        validate_rule_fixtures(dup)

    mismatch = _sample_rule(
        platform="IOS",
        applicability={"stores": ["APP_STORE"], "artifact_types": ["IPA"]},
        fixtures={
            "positive": "fixtures/rules/RULE-AND-001/pos.apk",
            "negative": "fixtures/rules/RULE-AND-001/neg.apk",
            "edge": ["fixtures/rules/RULE-AND-001/edge.apk"],
        },
    )
    with pytest.raises(RulePackError, match="invalid extension"):
        validate_rule_fixtures(mismatch)
