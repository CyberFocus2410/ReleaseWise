"""Parametrized fixture tests: one pytest case per fixture across all 27 active rules (81 cases)."""

from __future__ import annotations

import json
import tempfile
from datetime import date
from pathlib import Path

import pytest

from appready_api.enums import (
    ArtifactTypeEnum,
    CheckResultEnum,
    NotAssessedReasonEnum,
    PlatformEnum,
)
from appready_rule_engine.executor import execute_rule
from appready_rule_engine.models import RuleEvalContext
from appready_rule_engine.registry import EVALUATOR_REGISTRY
from appready_rulepack.catalog import build_default_rules
from appready_rulepack.pack import validate_rule_fixtures
from appready_worker.extractor import (
    extract_android_evidence,
    extract_ios_evidence,
    extract_zip_to_dir,
)
from appready_worker.intake import validate_and_extract_artifact

ROOT = Path(__file__).resolve().parents[2]
RULES_BY_ID = {r.id: r for r in build_default_rules() if r.status == "ACTIVE"}

ReasonCode = NotAssessedReasonEnum
EXPECTED_MATRIX: dict[str, dict[str, tuple[CheckResultEnum, NotAssessedReasonEnum | None]]] = {
    "RULE-AND-001": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.FAILED, None),
    },
    "RULE-AND-003": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.FAILED, None),
    },
    "RULE-AND-004": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-AND-005": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.NOT_APPLICABLE, None),
    },
    "RULE-AND-006": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-AND-007": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-AND-009": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-AND-010": {
        "pos": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.INPUT_MISSING),
        "neg": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.INPUT_MISSING),
        "edge": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.INSUFFICIENT_IDENTIFIERS),
    },
    "RULE-AND-011": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.FAILED, None),
    },
    "RULE-AND-012": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-AND-013": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-AND-015": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.NOT_APPLICABLE, None),
    },
    "RULE-IOS-001": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.FAILED, None),
    },
    "RULE-IOS-002": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.FAILED, None),
    },
    "RULE-IOS-003": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.UNSUPPORTED_FORMAT_VARIANT),
    },
    "RULE-IOS-005": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-IOS-006": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.FAILED, None),
    },
    "RULE-IOS-007": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-IOS-008": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.FAILED, None),
    },
    "RULE-IOS-010": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.UNSUPPORTED_FORMAT_VARIANT),
    },
    "RULE-IOS-011": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-IOS-012": {
        "pos": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.INPUT_MISSING),
        "neg": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.INPUT_MISSING),
        "edge": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.INSUFFICIENT_IDENTIFIERS),
    },
    "RULE-IOS-013": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-IOS-014": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.PASSED, None),
    },
    "RULE-IOS-015": {
        "pos": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.REQUIRES_MACOS_TOOLCHAIN),
        "neg": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.REQUIRES_MACOS_TOOLCHAIN),
        "edge": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.REQUIRES_MACOS_TOOLCHAIN),
    },
    "RULE-XPL-004": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.NOT_ASSESSED, NotAssessedReasonEnum.INPUT_MISSING),
    },
    "RULE-XPL-009": {
        "pos": (CheckResultEnum.FAILED, None),
        "neg": (CheckResultEnum.PASSED, None),
        "edge": (CheckResultEnum.NOT_APPLICABLE, None),
    },
}

_CASES = [
    (rid, case_name, *EXPECTED_MATRIX[rid][case_name])
    for rid in sorted(RULES_BY_ID)
    for case_name in ("pos", "neg", "edge")
]


@pytest.mark.parametrize(
    ("rule_id", "case_name", "expected_result", "expected_reason"),
    _CASES,
    ids=[f"{r}-{c}" for r, c, _, _ in _CASES],
)
def test_rule_fixture_case(
    rule_id: str,
    case_name: str,
    expected_result: CheckResultEnum,
    expected_reason: NotAssessedReasonEnum | None,
) -> None:
    rule = RULES_BY_ID[rule_id]
    validate_rule_fixtures(rule)
    rel = (
        rule.fixtures.positive
        if case_name == "pos"
        else (rule.fixtures.negative if case_name == "neg" else rule.fixtures.edge[0])
    )
    fpath = ROOT / rel
    assert fpath.exists(), f"Missing fixture {fpath}"

    ext = fpath.suffix.lower()
    art = (
        ArtifactTypeEnum.IPA
        if ext == ".ipa"
        else (ArtifactTypeEnum.AAB if ext == ".aab" else ArtifactTypeEnum.APK)
    )
    plat = PlatformEnum.IOS if art is ArtifactTypeEnum.IPA else PlatformEnum.ANDROID

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        validate_and_extract_artifact(
            fpath, declared_filename=fpath.name, extract_dir=td_path / "intake"
        )
        ext_dir = td_path / "scan"
        extract_zip_to_dir(fpath, ext_dir)
        ev = (
            extract_ios_evidence(ext_dir)
            if plat is PlatformEnum.IOS
            else extract_android_evidence(ext_dir, art)
        )

    decls: dict[str, object] = {"form_factor": "PHONE_TABLET", "osv_lookup_enabled": False}
    if rule_id in {"RULE-AND-010", "RULE-IOS-012"} and case_name == "edge":
        decls["osv_lookup_enabled"] = True
    elif rule_id == "RULE-XPL-004":
        if case_name == "pos":
            decls["listing"] = {"title": "TODO App"}
        elif case_name == "neg":
            decls["listing"] = {"title": "AppReady Music"}
    elif rule_id == "RULE-XPL-009":
        if case_name == "pos":
            decls.update({"previous_high_critical_count": 0, "current_high_critical_count": 2})
        elif case_name == "neg":
            decls.update({"previous_high_critical_count": 2, "current_high_critical_count": 1})

    out = execute_rule(
        rule,
        RuleEvalContext(plat, art, ev, decls, date(2026, 11, 28)),
        EVALUATOR_REGISTRY[rule.evaluator_id],
    )
    assert out.result is expected_result
    assert out.reason_code is expected_reason


def test_sha256sums_has_all_81_fixtures() -> None:
    sums = json.loads((ROOT / "fixtures" / "rules" / "SHA256SUMS.json").read_text(encoding="utf-8"))
    assert len(sums) == 81
