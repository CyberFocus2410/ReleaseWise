"""Automatic real-IPA corpus test (skips honestly when no human-supplied IPAs exist)."""

from __future__ import annotations

import tempfile
from datetime import date
from pathlib import Path

import pytest

from appready_api.enums import ArtifactTypeEnum, CheckResultEnum, PlatformEnum
from appready_rule_engine.executor import execute_rule
from appready_rule_engine.models import RuleEvalContext
from appready_rule_engine.registry import EVALUATOR_REGISTRY
from appready_rulepack.catalog import build_default_rules
from appready_worker.extractor import extract_ios_evidence
from appready_worker.intake import validate_and_extract_artifact

IOS_CORPUS_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "corpus" / "ios"


def _human_ipas() -> list[Path]:
    if not IOS_CORPUS_DIR.exists():
        return []
    return sorted(IOS_CORPUS_DIR.glob("*.ipa"))


def test_real_xcode_ipa_corpus() -> None:
    ipas = _human_ipas()
    if not ipas:
        pytest.skip("NOT RUN: no human-supplied Xcode IPAs in fixtures/corpus/ios/")

    ios_rules = [
        r for r in build_default_rules() if r.status == "ACTIVE" and r.platform is PlatformEnum.IOS
    ]
    for ipa in ipas:
        with tempfile.TemporaryDirectory() as td:
            ext = Path(td) / "ext"
            res = validate_and_extract_artifact(ipa, declared_filename=ipa.name, extract_dir=ext)
            assert res.artifact_type is ArtifactTypeEnum.IPA
            ev = extract_ios_evidence(ext)
            ctx = RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                ev,
                {"osv_lookup_enabled": False},
                date(2026, 12, 2),
            )
            for rule in ios_rules:
                out = execute_rule(rule, ctx, EVALUATOR_REGISTRY[rule.evaluator_id])
                assert out.result in set(CheckResultEnum)
