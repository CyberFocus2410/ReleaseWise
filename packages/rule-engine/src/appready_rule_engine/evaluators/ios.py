"""Pure iOS rule evaluators (rules.md A.4, FR-IOS-001..005)."""

from __future__ import annotations

import re

from appready_api.enums import CheckResultEnum, EvidenceTypeEnum, NotAssessedReasonEnum
from appready_rule_engine.models import CheckOutcome, EvidenceItem, RuleDefinition, RuleEvalContext

PLACEHOLDER_WORDS = ("todo", "lorem", "test", "placeholder", "fixme")


def eval_ios_required_sdk(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    plist = ctx.evidence["ios.info_plist"]
    sdk_name = str(plist.get("DTSDKName", ""))
    m = re.search(r"iphoneos(\d+)", sdk_name)
    if not m:
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.INPUT_MISSING,
            summary="DTSDKName not found or unparseable in Info.plist.",
        )
    major = int(m.group(1))
    ev = EvidenceItem(
        evidence_type=EvidenceTypeEnum.STATIC,
        location="Info.plist:DTSDKName",
        value=sdk_name,
        engine="IpaPlistParser@1.0.0",
    )
    if major >= 26:
        return CheckOutcome(
            result=CheckResultEnum.PASSED,
            summary=f"Built with iOS {major} SDK (>= 26).",
            evidence=(ev,),
        )
    return CheckOutcome(
        result=CheckResultEnum.FAILED,
        summary=f"Built with {sdk_name}; App Store Connect requires iOS 26 SDK / Xcode 26+.",
        evidence=(ev,),
    )


def eval_ios_privacy_manifest(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    pm = ctx.evidence["ios.privacy_manifest"]
    if not pm.get("present"):
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="App-level PrivacyInfo.xcprivacy is missing.",
        )
    errors: list[str] = pm.get("errors", [])
    if errors:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"PrivacyInfo.xcprivacy validation errors: {'; '.join(errors)}",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="PrivacyInfo.xcprivacy is present and schema-valid.",
    )


def eval_ios_required_reason_api(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    macho = ctx.evidence["ios.macho"]
    if macho.get("is_encrypted") is True:
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.UNSUPPORTED_FORMAT_VARIANT,
            summary=(
                "This IPA's binary is FairPlay-encrypted; required-reason API symbol checks "
                "could not be assessed."
            ),
        )
    pm = ctx.evidence.get("ios.privacy_manifest", {})
    declared = set(pm.get("accessed_api_categories", []))
    detected = set(macho.get("required_reason_categories", []))
    missing = sorted(detected - declared)
    if missing:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=(
                f"Detected symbol-level usage of {', '.join(missing)} without declaration in "
                "NSPrivacyAccessedAPITypes (static detection; may miss usages, "
                "cannot prove intent)."
            ),
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="No undeclared required-reason API categories detected (static symbol check).",
    )


def eval_ios_purpose_strings(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    plist = ctx.evidence["ios.info_plist"]
    needed_keys: list[str] = ctx.evidence.get("ios.required_purpose_keys", [])
    missing = [k for k in needed_keys if k not in plist]
    if missing:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"Missing purpose string key(s): {', '.join(missing)}.",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="Required NS*UsageDescription keys present for linked frameworks.",
    )


def eval_ios_purpose_quality(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    plist = ctx.evidence["ios.info_plist"]
    usage_items = {
        k: str(v) for k, v in plist.items() if k.startswith("NS") and k.endswith("UsageDescription")
    }
    if not usage_items:
        return CheckOutcome(
            result=CheckResultEnum.NOT_APPLICABLE,
            applicable_condition="no NS*UsageDescription keys",
            summary="No purpose strings present to check.",
        )
    weak: list[str] = []
    for k, v in usage_items.items():
        stripped = v.strip()
        if len(stripped) < 10 or any(w in stripped.lower() for w in PLACEHOLDER_WORDS):
            weak.append(k)
    if weak:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"Weak or placeholder purpose string(s): {', '.join(weak)}.",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="All purpose strings meet minimum length and non-placeholder checks.",
    )


def eval_ios_ats(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    plist = ctx.evidence["ios.info_plist"]
    ats = plist.get("NSAppTransportSecurity", {})
    if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="NSAllowsArbitraryLoads is enabled in NSAppTransportSecurity.",
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="ATS is not globally disabled.")


def eval_ios_distribution_signing(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    if ctx.declarations.get("ios_distribution_intent") in {"AD_HOC", "TESTFLIGHT"}:
        return CheckOutcome(
            result=CheckResultEnum.NOT_APPLICABLE,
            applicable_condition="ios_distribution_intent != APP_STORE",
            summary="App Store distribution signing check skipped for non-store intent.",
        )
    profile = ctx.evidence["ios.provisioning"]
    if (
        profile.get("get_task_allow") is True
        or profile.get("has_provisioned_devices") is True
        or profile.get("provisions_all_devices") is True
    ):
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="IPA appears signed with development, ad-hoc, or enterprise profile.",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="Provisioning profile matches App Store distribution indicators.",
    )


def eval_ios_binary_hardening(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    macho = ctx.evidence["ios.macho"]
    if macho.get("is_encrypted") is True:
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.UNSUPPORTED_FORMAT_VARIANT,
            summary="Encrypted IPA binary; Mach-O hardening flags not assessed.",
        )
    if not macho.get("has_pie", False):
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="Mach-O binary does not have MH_PIE enabled.",
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="Mach-O PIE hardening flag present.")


def eval_ios_secrets(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    hits: list[dict[str, str]] = ctx.evidence.get("secrets", [])
    if hits:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"Detected {len(hits)} potential embedded secret(s) (masked).",
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="No embedded secret patterns found.")


def eval_ios_export_compliance(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    plist = ctx.evidence["ios.info_plist"]
    if "ITSAppUsesNonExemptEncryption" not in plist:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="ITSAppUsesNonExemptEncryption key is absent from Info.plist.",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="ITSAppUsesNonExemptEncryption key is present.",
    )


def eval_ios_bundle_sanity(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    plist = ctx.evidence["ios.info_plist"]
    bid = str(plist.get("CFBundleIdentifier", ""))
    short_ver = str(plist.get("CFBundleShortVersionString", ""))
    build_ver = str(plist.get("CFBundleVersion", ""))
    if not bid or bid.startswith(("com.example", "org.example")) or not short_ver or not build_ver:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="Invalid or placeholder CFBundleIdentifier or missing bundle version keys.",
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="Bundle metadata keys are valid.")


def eval_ios_macos_only(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    return CheckOutcome(
        result=CheckResultEnum.NOT_ASSESSED,
        reason_code=NotAssessedReasonEnum.REQUIRES_MACOS_TOOLCHAIN,
        summary="Requires macOS/Xcode archive validation; not assessed on Linux.",
    )
