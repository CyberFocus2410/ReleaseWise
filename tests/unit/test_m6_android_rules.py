"""Unit & fixture tests for M6 Android parsers, secret masking, and all M6 rules."""

from __future__ import annotations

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
from appready_worker.engines.android import (
    mask_secret,
    parse_elf_pt_load_alignment,
    scan_bytes_for_secrets,
)


def _rule(rule_id: str, evaluator_id: str, status: str = "ACTIVE") -> RuleDefinition:
    return RuleDefinition.model_validate(
        {
            "id": rule_id,
            "version": 1,
            "title": rule_id,
            "type": "MANDATORY_TECHNICAL",
            "platform": "ANDROID",
            "category": "BUILD",
            "status": status,
            "evaluator_id": evaluator_id,
            "detection": "DETERMINISTIC",
            "requires": [],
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
            "limitations": "Static manifest check.",
            "remediation": {"steps": ["Fix."], "verify": ["Re-scan."]},
            "fixtures": {"positive": "pos.apk", "negative": "neg.apk", "edge": ["edge.apk"]},
            "expected": {"positive": "FAILED", "negative": "PASSED"},
            "owner": "rules-team",
        }
    )


def _make_elf64(p_align: int) -> bytes:
    # Minimal 64-byte ELF64 header + 1 PT_LOAD Phdr (56 bytes)
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<Q", hdr, 32, 64)  # e_phoff
    struct.pack_into("<HH", hdr, 54, 56, 1)  # e_phentsize, e_phnum
    phdr = bytearray(56)
    struct.pack_into("<I", phdr, 0, 1)  # PT_LOAD
    struct.pack_into("<Q", phdr, 48, p_align)
    return bytes(hdr + phdr)


def test_elf_16kb_alignment_parser_and_evaluator() -> None:
    res_bad = parse_elf_pt_load_alignment(_make_elf64(0x1000))
    assert res_bad.is_64bit and res_bad.min_pt_load_align == 0x1000

    res_ok = parse_elf_pt_load_alignment(_make_elf64(0x4000))
    assert res_ok.is_64bit and res_ok.min_pt_load_align == 0x4000

    # RULE-AND-002 stays DRAFT_BLOCKED until F-05 effective date is resolved
    blocked = _rule("RULE-AND-002", "android.16kb_alignment", status="DRAFT_BLOCKED")
    ctx = RuleEvalContext(
        platform=PlatformEnum.ANDROID,
        artifact_type=ArtifactTypeEnum.APK,
        evidence={"android.manifest": {"targetSdkVersion": 35}},
        today=date(2026, 11, 28),
    )
    out = execute_rule(blocked, ctx, EVALUATOR_REGISTRY["android.16kb_alignment"])
    assert out.result is CheckResultEnum.NOT_APPLICABLE


def test_secret_scanner_masks_evidence_at_write_time() -> None:
    fake_aws = "AKIA" + "FIXTUREONLY12345"
    assert mask_secret(fake_aws) == "AK***45"
    hits = scan_bytes_for_secrets("assets/prod.env", f"AWS_KEY={fake_aws}".encode())
    assert len(hits) == 1
    assert fake_aws not in hits[0]["excerpt"]
    assert hits[0]["excerpt"] == "AK***45"


def test_android_active_rules_positive_negative_edge() -> None:
    today = date(2026, 11, 28)

    # RULE-AND-001: target 35 phone -> FAILED; target 36 -> PASSED; target 35 wear -> PASSED;
    # undeclared form factor < 36 -> NOT_ASSESSED: INPUT_MISSING
    r001 = _rule("RULE-AND-001", "android.target_sdk")
    ev001 = EVALUATOR_REGISTRY[r001.evaluator_id]
    assert (
        execute_rule(
            r001,
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"targetSdkVersion": 35}},
                {"form_factor": "PHONE_TABLET"},
                today,
            ),
            ev001,
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            r001,
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"targetSdkVersion": 36}},
                {"form_factor": "PHONE_TABLET"},
                today,
            ),
            ev001,
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            r001,
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"targetSdkVersion": 35}},
                {"form_factor": "WEAR_OS"},
                today,
            ),
            ev001,
        ).result
        is CheckResultEnum.PASSED
    )
    na = execute_rule(
        r001,
        RuleEvalContext(
            PlatformEnum.ANDROID,
            ArtifactTypeEnum.APK,
            {"android.manifest": {"targetSdkVersion": 35}},
            {},
            today,
        ),
        ev001,
    )
    assert na.result is CheckResultEnum.NOT_ASSESSED
    assert na.reason_code is NotAssessedReasonEnum.INPUT_MISSING

    # RULE-AND-003 cleartext
    r003 = _rule("RULE-AND-003", "android.cleartext")
    assert (
        execute_rule(
            r003,
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"usesCleartextTraffic": True}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY[r003.evaluator_id],
        ).result
        is CheckResultEnum.FAILED
    )

    # RULE-AND-004 debuggable
    r004 = _rule("RULE-AND-004", "android.debuggable")
    assert (
        execute_rule(
            r004,
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"debuggable": True}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY[r004.evaluator_id],
        ).result
        is CheckResultEnum.FAILED
    )

    # RULE-AND-005 debug cert: APK -> FAILED, AAB -> NOT_APPLICABLE
    r005 = _rule("RULE-AND-005", "android.debug_cert")
    assert (
        execute_rule(
            r005,
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.signing": {"subject": "CN=Android Debug,O=Android,C=US"}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY[r005.evaluator_id],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            r005,
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.AAB,
                {"android.signing": {"subject": "CN=Android Debug"}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY[r005.evaluator_id],
        ).result
        is CheckResultEnum.NOT_APPLICABLE
    )

    # RULE-AND-006, 007, 009, 011, 012, 013, 015
    assert (
        execute_rule(
            _rule("RULE-AND-006", "android.backup"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"allowBackup": True}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.backup"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-007", "android.exported_components"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"components": [{"exported": True, "permission": None}]}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.exported_components"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-011", "android.placeholder_id"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"package": "com.example.app"}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.placeholder_id"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-012", "android.user_ca"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.nsc": {"trustsUserCaInRelease": True}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.user_ca"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-013", "android.app_links"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"https_browsable_links": [{"autoVerify": False}]}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.app_links"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-015", "android.aab_structure"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.AAB,
                {"android.aab": {"valid": True}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.aab_structure"],
        ).result
        is CheckResultEnum.PASSED
    )
    # Cover remaining PASSED/FAILED/NOT_APPLICABLE branches for >=80% evaluator coverage
    assert (
        execute_rule(
            _rule("RULE-AND-003", "android.cleartext"),
            RuleEvalContext(
                PlatformEnum.ANDROID, ArtifactTypeEnum.APK, {"android.manifest": {}}, {}, today
            ),
            EVALUATOR_REGISTRY["android.cleartext"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-004", "android.debuggable"),
            RuleEvalContext(
                PlatformEnum.ANDROID, ArtifactTypeEnum.APK, {"android.manifest": {}}, {}, today
            ),
            EVALUATOR_REGISTRY["android.debuggable"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-005", "android.debug_cert"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.signing": {"subject": "CN=Release"}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.debug_cert"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-006", "android.backup"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"allowBackup": False}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.backup"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-007", "android.exported_components"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"components": []}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.exported_components"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-009", "android.secrets"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"secrets": [{"location": "a", "excerpt": "AK***45"}]},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.secrets"],
        ).result
        is CheckResultEnum.FAILED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-009", "android.secrets"),
            RuleEvalContext(
                PlatformEnum.ANDROID, ArtifactTypeEnum.APK, {"secrets": []}, {}, today
            ),
            EVALUATOR_REGISTRY["android.secrets"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-011", "android.placeholder_id"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"package": "com.acme.notes"}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.placeholder_id"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-012", "android.user_ca"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.nsc": {"trustsUserCaInRelease": False}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.user_ca"],
        ).result
        is CheckResultEnum.PASSED
    )
    assert (
        execute_rule(
            _rule("RULE-AND-013", "android.app_links"),
            RuleEvalContext(
                PlatformEnum.ANDROID,
                ArtifactTypeEnum.APK,
                {"android.manifest": {"https_browsable_links": [{"autoVerify": True}]}},
                {},
                today,
            ),
            EVALUATOR_REGISTRY["android.app_links"],
        ).result
        is CheckResultEnum.PASSED
    )
