"""Pure Android rule evaluators (rules.md A.3, FR-AND-001..005)."""

from __future__ import annotations

from appready_api.enums import (
    ArtifactTypeEnum,
    CheckResultEnum,
    EvidenceTypeEnum,
    NotAssessedReasonEnum,
)
from appready_rule_engine.models import CheckOutcome, EvidenceItem, RuleDefinition, RuleEvalContext

FORM_FACTOR_THRESHOLDS: dict[str, int] = {
    "PHONE_TABLET": 36,
    "WEAR_OS": 35,
    "AUTOMOTIVE": 35,
    "TV": 34,
    "XR": 34,
}


def eval_android_target_sdk(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    manifest = ctx.evidence["android.manifest"]
    target_sdk = manifest.get("targetSdkVersion")
    if not isinstance(target_sdk, int):
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.INPUT_MISSING,
            summary="targetSdkVersion is absent from AndroidManifest.xml.",
        )

    form_factor = ctx.declarations.get("form_factor")
    ev = EvidenceItem(
        evidence_type=EvidenceTypeEnum.STATIC,
        location="AndroidManifest.xml:uses-sdk@targetSdkVersion",
        value=str(target_sdk),
        engine="AndroidManifestParser@1.0.0",
    )
    if not form_factor:
        if target_sdk >= 36:
            return CheckOutcome(
                result=CheckResultEnum.PASSED,
                summary=f"targetSdkVersion is {target_sdk} (>= 36).",
                evidence=(ev,),
            )
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.INPUT_MISSING,
            summary=(
                f"targetSdkVersion is {target_sdk} (< 36) and form factor is undeclared; "
                "threshold depends on form factor."
            ),
            evidence=(ev,),
        )

    threshold = FORM_FACTOR_THRESHOLDS.get(str(form_factor), 36)
    if target_sdk >= threshold:
        return CheckOutcome(
            result=CheckResultEnum.PASSED,
            summary=(
                f"targetSdkVersion {target_sdk} meets {form_factor} threshold (>= {threshold})."
            ),
            evidence=(ev,),
        )
    return CheckOutcome(
        result=CheckResultEnum.FAILED,
        summary=f"targetSdkVersion is {target_sdk}; {form_factor} requires >= {threshold}.",
        evidence=(ev,),
    )


def eval_android_16kb_alignment(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    manifest = ctx.evidence["android.manifest"]
    target_sdk = int(manifest.get("targetSdkVersion", 0))
    if target_sdk < 35:
        return CheckOutcome(
            result=CheckResultEnum.NOT_APPLICABLE,
            applicable_condition="targetSdkVersion < 35",
            summary="16 KB page-size check applies when targetSdkVersion >= 35.",
        )
    libs: list[dict[str, object]] = ctx.evidence.get("android.elf_libs", [])
    if not libs:
        return CheckOutcome(
            result=CheckResultEnum.PASSED,
            summary="No 64-bit native (.so) libraries detected.",
        )
    bad = [lib for lib in libs if int(str(lib.get("pt_load_align", 0))) < 0x4000]
    if bad:
        ev = tuple(
            EvidenceItem(
                evidence_type=EvidenceTypeEnum.STATIC,
                location=str(b["path"]),
                value=f"p_align={b.get('pt_load_align')}",
                engine="ElfAlignmentChecker@1.0.0",
            )
            for b in bad
        )
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"{len(bad)} 64-bit native library(ies) have PT_LOAD p_align < 0x4000.",
            evidence=ev,
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="All 64-bit native libraries satisfy 16 KB PT_LOAD alignment.",
    )


def eval_android_cleartext(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    manifest = ctx.evidence["android.manifest"]
    nsc = ctx.evidence.get("android.nsc", {})
    uses_cleartext = manifest.get("usesCleartextTraffic") is True
    nsc_cleartext = nsc.get("cleartextTrafficPermitted") is True
    if uses_cleartext or nsc_cleartext:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="Cleartext traffic is permitted in manifest or Network Security Config.",
            evidence=(
                EvidenceItem(
                    evidence_type=EvidenceTypeEnum.STATIC,
                    location="AndroidManifest.xml:application@usesCleartextTraffic",
                    value=str(uses_cleartext or nsc_cleartext),
                    engine="AndroidManifestParser@1.0.0",
                ),
            ),
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="No cleartext traffic flag enabled in manifest or Network Security Config.",
    )


def eval_android_debuggable(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    manifest = ctx.evidence["android.manifest"]
    if manifest.get("debuggable") is True:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="android:debuggable is true.",
            evidence=(
                EvidenceItem(
                    evidence_type=EvidenceTypeEnum.STATIC,
                    location="AndroidManifest.xml:application@debuggable",
                    value="true",
                    engine="AndroidManifestParser@1.0.0",
                ),
            ),
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="android:debuggable is not enabled.")


def eval_android_debug_cert(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    if ctx.artifact_type is ArtifactTypeEnum.AAB:
        return CheckOutcome(
            result=CheckResultEnum.NOT_APPLICABLE,
            applicable_condition="artifact_type:AAB (Play App Signing)",
            summary="Debug signing check is not applicable to AAB bundles.",
        )
    signing = ctx.evidence["android.signing"]
    subject = str(signing.get("subject", ""))
    if "CN=Android Debug" in subject:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="APK is signed with the Android debug certificate.",
            evidence=(
                EvidenceItem(
                    evidence_type=EvidenceTypeEnum.STATIC,
                    location="META-INF/*.RSA",
                    value=subject,
                    engine="ApkSigningInspector@1.0.0",
                ),
            ),
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="Release signing certificate used.")


def eval_android_backup(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    manifest = ctx.evidence["android.manifest"]
    allow_backup = manifest.get("allowBackup", True)
    has_rules = bool(manifest.get("dataExtractionRules") or manifest.get("fullBackupContent"))
    if allow_backup and not has_rules:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="allowBackup is enabled without dataExtractionRules or fullBackupContent.",
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="Backup disabled or rules present.")


def eval_android_exported_components(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    manifest = ctx.evidence["android.manifest"]
    unprotected = [
        c
        for c in manifest.get("components", [])
        if c.get("exported") is True and not c.get("permission") and not c.get("is_launcher")
    ]
    if unprotected:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"{len(unprotected)} exported component(s) lack a protecting permission.",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="No unprotected exported components detected.",
    )


def eval_android_secrets(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    hits: list[dict[str, str]] = ctx.evidence.get("secrets", [])
    if hits:
        ev = tuple(
            EvidenceItem(
                evidence_type=EvidenceTypeEnum.STATIC,
                location=h["location"],
                value=h["excerpt"],
                engine="SecretScanner@1.0.0",
            )
            for h in hits
        )
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"Detected {len(hits)} potential embedded secret(s) (masked).",
            evidence=ev,
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="No embedded secret patterns found.")


def eval_android_placeholder_id(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    manifest = ctx.evidence["android.manifest"]
    pkg = str(manifest.get("package", ""))
    if pkg.startswith(("com.example", "org.example", "com.test.")):
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"Placeholder applicationId detected: {pkg}",
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="Application ID is non-placeholder.")


def eval_android_user_ca(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    nsc = ctx.evidence["android.nsc"]
    if nsc.get("trustsUserCaInRelease") is True:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="Network Security Config trusts user-installed CAs outside debug-overrides.",
        )
    return CheckOutcome(result=CheckResultEnum.PASSED, summary="User CAs not trusted in release.")


def eval_android_app_links(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    manifest = ctx.evidence["android.manifest"]
    unverified = [
        lnk
        for lnk in manifest.get("https_browsable_links", [])
        if lnk.get("autoVerify") is not True
    ]
    if unverified:
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary="HTTPS BROWSABLE intent-filter lacks android:autoVerify='true'.",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED, summary="All HTTPS App Links use autoVerify."
    )


def eval_android_aab_structure(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    if ctx.artifact_type is not ArtifactTypeEnum.AAB:
        return CheckOutcome(
            result=CheckResultEnum.NOT_APPLICABLE,
            applicable_condition="artifact_type != AAB",
            summary="AAB structural validity applies only to AAB bundles.",
        )
    aab = ctx.evidence["android.aab"]
    if aab.get("valid") is True:
        return CheckOutcome(result=CheckResultEnum.PASSED, summary="AAB bundle structure is valid.")
    return CheckOutcome(
        result=CheckResultEnum.FAILED,
        summary="AAB bundle is missing BundleConfig.pb or valid base module.",
    )
