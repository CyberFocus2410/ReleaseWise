"""Unit & fixture tests for M7 iOS parsers (plist, Mach-O encryption) and all M7 rules."""

from __future__ import annotations

import plistlib
import struct
from datetime import date

from appready_api.enums import (
    ArtifactTypeEnum,
    CheckResultEnum,
    NotAssessedReasonEnum,
    PlatformEnum,
)
from appready_rule_engine.executor import execute_rule
from appready_rule_engine.models import RuleDefinition, RuleEvalContext
from appready_rule_engine.registry import EVALUATOR_REGISTRY
from appready_worker.engines.ios import (
    LC_ENCRYPTION_INFO_64,
    MH_MAGIC_64,
    MH_PIE,
    parse_macho_64,
    validate_privacy_manifest,
)


def _ios_rule(rule_id: str, evaluator_id: str, status: str = "ACTIVE") -> RuleDefinition:
    return RuleDefinition.model_validate(
        {
            "id": rule_id,
            "version": 1,
            "title": rule_id,
            "type": "MANDATORY_TECHNICAL",
            "platform": "IOS",
            "category": "BUILD",
            "status": status,
            "evaluator_id": evaluator_id,
            "detection": "DETERMINISTIC",
            "requires": [],
            "applicability": {"stores": ["APP_STORE"], "artifact_types": ["IPA"]},
            "effective_from": "2026-04-28",
            "severity_default": "HIGH",
            "confidence_model": "DETERMINISTIC",
            "sources": [
                {
                    "url": "https://developer.apple.com/news/upcoming-requirements/?id=04282026a",
                    "section": "Requirements",
                    "retrieved_at": "2026-11-28",
                }
            ],
            "last_verified_at": "2026-11-28",
            "limitations": "Static IPA check on Linux.",
            "remediation": {"steps": ["Fix."], "verify": ["Archive & validate in Xcode."]},
            "fixtures": {"positive": "pos.ipa", "negative": "neg.ipa", "edge": ["edge.ipa"]},
            "expected": {"positive": "FAILED", "negative": "PASSED"},
            "owner": "rules-team",
        }
    )


def _make_macho64(*, encrypted: bool, pie: bool) -> bytes:
    # mach_header_64 (32 bytes) + LC_ENCRYPTION_INFO_64 (24 bytes)
    flags = MH_PIE if pie else 0
    hdr = struct.pack("<IiiIIIII", MH_MAGIC_64, 0x0100000C, 0, 2, 1, 24, flags, 0)
    cryptid = 1 if encrypted else 0
    lc = struct.pack("<IIIII", LC_ENCRYPTION_INFO_64, 24, 0, 0, cryptid) + b"\x00" * 4
    return hdr + lc


def test_macho_encrypted_binary_detection() -> None:
    enc = parse_macho_64(_make_macho64(encrypted=True, pie=True))
    assert enc.is_encrypted is True
    assert enc.has_pie is True

    plain = parse_macho_64(_make_macho64(encrypted=False, pie=False))
    assert plain.is_encrypted is False
    assert plain.has_pie is False


def test_privacy_manifest_validator() -> None:
    valid_pm = plistlib.dumps(
        {
            "NSPrivacyTracking": False,
            "NSPrivacyTrackingDomains": [],
            "NSPrivacyCollectedDataTypes": [],
            "NSPrivacyAccessedAPITypes": [],
        }
    )
    assert validate_privacy_manifest(valid_pm) == []

    bad_pm = plistlib.dumps({"NSPrivacyTracking": "yes", "UnknownKey": 1})
    errs = validate_privacy_manifest(bad_pm)
    assert len(errs) == 2


def test_ios_rules_and_encrypted_ipa_handling() -> None:
    today = date(2026, 11, 28)

    # RULE-IOS-001: SDK 18 -> FAILED, SDK 26 -> PASSED
    r001 = _ios_rule("RULE-IOS-001", "ios.required_sdk")
    assert (
        execute_rule(
            r001,
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.info_plist": {"DTSDKName": "iphoneos18.2"}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY[r001.evaluator_id],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            r001,
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.info_plist": {"DTSDKName": "iphoneos26.0"}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY[r001.evaluator_id],
        ).result
        is CheckResultEnum.PASSED
    )

    # RULE-IOS-003 & 010 on encrypted binary -> NOT_ASSESSED: UNSUPPORTED_FORMAT_VARIANT
    enc_ctx = RuleEvalContext(
        PlatformEnum.IOS,
        ArtifactTypeEnum.IPA,
        {"ios.macho": {"is_encrypted": True, "has_pie": True}},
        {},
        today,
    )
    for rid, eid in (
        ("RULE-IOS-003", "ios.required_reason_api"),
        ("RULE-IOS-010", "ios.binary_hardening"),
    ):
        res = execute_rule(_ios_rule(rid, eid), enc_ctx, EVALUATOR_REGISTRY[eid])
        assert res.result is CheckResultEnum.NOT_ASSESSED
        assert res.reason_code is NotAssessedReasonEnum.UNSUPPORTED_FORMAT_VARIANT

    # RULE-IOS-005, 006, 007, 008, 013, 014, 015
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-005", "ios.purpose_strings"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.info_plist": {}, "ios.required_purpose_keys": ["NSCameraUsageDescription"]},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.purpose_strings"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-006", "ios.purpose_quality"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.info_plist": {"NSCameraUsageDescription": "TODO"}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.purpose_quality"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-007", "ios.ats"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.info_plist": {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.ats"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-008", "ios.distribution_signing"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.provisioning": {"get_task_allow": True}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.distribution_signing"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-015", "ios.macos_only"),
            RuleEvalContext(PlatformEnum.IOS, ArtifactTypeEnum.IPA, {}, {}, today),
            EVALUATOR_REGISTRY["ios.macos_only"],
        ).reason_code
        is NotAssessedReasonEnum.REQUIRES_MACOS_TOOLCHAIN
    )
    # RULE-IOS-009 stays DRAFT_BLOCKED
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-009", "ios.required_sdk", status="DRAFT_BLOCKED"),
            RuleEvalContext(PlatformEnum.IOS, ArtifactTypeEnum.IPA, {}, {}, today),
            EVALUATOR_REGISTRY["ios.required_sdk"],
        ).result
        is CheckResultEnum.NOT_APPLICABLE
    )
    # Cover remaining iOS evaluator branches for >=80% coverage
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-002", "ios.privacy_manifest"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.privacy_manifest": {"present": True, "errors": []}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.privacy_manifest"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-003", "ios.required_reason_api"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {
                    "ios.macho": {"is_encrypted": False, "required_reason_categories": ["stat"]},
                    "ios.privacy_manifest": {"accessed_api_categories": []},
                },
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.required_reason_api"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-010", "ios.binary_hardening"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.macho": {"is_encrypted": False, "has_pie": True}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.binary_hardening"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-013", "ios.export_compliance"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {"ios.info_plist": {"ITSAppUsesNonExemptEncryption": False}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.export_compliance"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _ios_rule("RULE-IOS-014", "ios.bundle_sanity"),
            RuleEvalContext(
                PlatformEnum.IOS,
                ArtifactTypeEnum.IPA,
                {
                    "ios.info_plist": {
                        "CFBundleIdentifier": "com.acme.app",
                        "CFBundleShortVersionString": "1.0.0",
                        "CFBundleVersion": "1",
                    }
                },
                {},
                today,
            ),
            EVALUATOR_REGISTRY["ios.bundle_sanity"],
        ).result
        is CheckResultEnum.PASSED
    )
