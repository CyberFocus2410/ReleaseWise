"""Default Rule Pack catalogue (rules.md Part A) with DRAFT_BLOCKED gates enforced."""

from __future__ import annotations

from appready_rule_engine.models import RuleDefinition


def _r(
    rule_id: str,
    title: str,
    platform: str,
    evaluator_id: str,
    *,
    category: str = "BUILD",
    rule_type: str = "MANDATORY_TECHNICAL",
    severity: str = "HIGH",
    status: str = "ACTIVE",
    artifact_types: list[str] | None = None,
    effective_from: str | None = "2026-08-31",
    source_url: str = "https://developer.android.com/google/play/requirements/target-sdk",
) -> RuleDefinition:
    arts = artifact_types or (
        ["APK", "AAB", "IPA"]
        if platform == "CROSS"
        else (["IPA"] if platform == "IOS" else ["APK", "AAB"])
    )
    stores = (
        ["GOOGLE_PLAY", "APP_STORE"]
        if platform == "CROSS"
        else (["APP_STORE"] if platform == "IOS" else ["GOOGLE_PLAY"])
    )
    if platform == "CROSS":
        pos_f = f"fixtures/rules/{rule_id}/pos.apk"
        neg_f = f"fixtures/rules/{rule_id}/neg.apk"
        edge_f = f"fixtures/rules/{rule_id}/edge.ipa"
    elif platform == "IOS":
        pos_f = f"fixtures/rules/{rule_id}/pos.ipa"
        neg_f = f"fixtures/rules/{rule_id}/neg.ipa"
        edge_f = f"fixtures/rules/{rule_id}/edge.ipa"
    elif rule_id == "RULE-AND-015":
        pos_f = f"fixtures/rules/{rule_id}/pos.aab"
        neg_f = f"fixtures/rules/{rule_id}/neg.aab"
        edge_f = f"fixtures/rules/{rule_id}/edge.apk"
    elif rule_id == "RULE-AND-005":
        pos_f = f"fixtures/rules/{rule_id}/pos.apk"
        neg_f = f"fixtures/rules/{rule_id}/neg.apk"
        edge_f = f"fixtures/rules/{rule_id}/edge.aab"
    else:
        pos_f = f"fixtures/rules/{rule_id}/pos.apk"
        neg_f = f"fixtures/rules/{rule_id}/neg.apk"
        edge_f = f"fixtures/rules/{rule_id}/edge.apk"
    return RuleDefinition.model_validate(
        {
            "id": rule_id,
            "version": 1,
            "title": title,
            "type": rule_type,
            "platform": platform,
            "category": category,
            "status": status,
            "evaluator_id": evaluator_id,
            "detection": "DETERMINISTIC",
            "requires": [],
            "applicability": {"stores": stores, "artifact_types": arts},
            "effective_from": effective_from,
            "severity_default": severity,
            "confidence_model": "DETERMINISTIC",
            "sources": [
                {
                    "url": source_url,
                    "section": "Requirements",
                    "retrieved_at": "2026-11-28",
                }
            ],
            "last_verified_at": "2026-11-28",
            "verification_sla_days": 90,
            "limitations": "Static package analysis only; does not prove runtime behaviour.",
            "remediation": {
                "steps": [f"Review {rule_id} evidence and update build configuration."],
                "verify": ["Re-upload build and re-run scan."],
            },
            "fixtures": {
                "positive": pos_f,
                "negative": neg_f,
                "edge": [edge_f],
            },
            "expected": {"positive": "FAILED", "negative": "PASSED"},
            "owner": "rules-team",
        }
    )


def build_default_rules() -> list[RuleDefinition]:
    """Return the MVP rule catalogue (DRAFT_BLOCKED rules never execute)."""
    ios_src = "https://developer.apple.com/news/upcoming-requirements/?id=04282026a"
    return [
        # Android rules
        _r("RULE-AND-001", "Target API meets Play requirement", "ANDROID", "android.target_sdk"),
        _r(
            "RULE-AND-002",
            "16 KB page-size compatibility",
            "ANDROID",
            "android.16kb_alignment",
            status="DRAFT_BLOCKED",
            effective_from=None,
            source_url="https://developer.android.com/guide/practices/page-sizes",
        ),
        _r(
            "RULE-AND-003",
            "Cleartext traffic permitted",
            "ANDROID",
            "android.cleartext",
            category="SECURITY",
            rule_type="RECOMMENDATION",
            severity="MEDIUM",
        ),
        _r(
            "RULE-AND-004",
            "Debuggable release build",
            "ANDROID",
            "android.debuggable",
            category="SECURITY",
            severity="CRITICAL",
        ),
        _r(
            "RULE-AND-005",
            "Debug or test signing certificate",
            "ANDROID",
            "android.debug_cert",
            category="SECURITY",
            severity="CRITICAL",
        ),
        _r(
            "RULE-AND-006",
            "Backup enabled without rules",
            "ANDROID",
            "android.backup",
            category="SECURITY",
            rule_type="RECOMMENDATION",
            severity="LOW",
        ),
        _r(
            "RULE-AND-007",
            "Exported components lacking protection",
            "ANDROID",
            "android.exported_components",
            category="SECURITY",
            rule_type="RECOMMENDATION",
            severity="LOW",
        ),
        _r(
            "RULE-AND-009",
            "Embedded secrets or key material",
            "ANDROID",
            "android.secrets",
            category="SECURITY",
            severity="HIGH",
        ),
        _r(
            "RULE-AND-010",
            "Known-vulnerable bundled library",
            "ANDROID",
            "common.osv_lookup",
            category="SECURITY",
            severity="HIGH",
            effective_from=None,
            source_url="https://osv.dev/",
        ),
        _r(
            "RULE-AND-011",
            "Placeholder application ID",
            "ANDROID",
            "android.placeholder_id",
            category="METADATA",
        ),
        _r(
            "RULE-AND-012",
            "User-installed CA trusted in release",
            "ANDROID",
            "android.user_ca",
            category="SECURITY",
            rule_type="RECOMMENDATION",
            severity="MEDIUM",
        ),
        _r(
            "RULE-AND-013",
            "App Links not verified",
            "ANDROID",
            "android.app_links",
            category="FUNCTIONALITY",
            rule_type="RECOMMENDATION",
            severity="LOW",
        ),
        _r(
            "RULE-AND-015",
            "AAB structural validity",
            "ANDROID",
            "android.aab_structure",
            artifact_types=["AAB"],
        ),
        # iOS rules
        _r(
            "RULE-IOS-001",
            "Built with required Xcode / iOS SDK",
            "IOS",
            "ios.required_sdk",
            effective_from="2026-04-28",
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-002",
            "Privacy manifest present and valid",
            "IOS",
            "ios.privacy_manifest",
            category="PRIVACY",
            effective_from="2024-05-01",
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-003",
            "Required-reason API usage declared",
            "IOS",
            "ios.required_reason_api",
            category="PRIVACY",
            effective_from="2024-05-01",
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-004",
            "Listed third-party SDK has manifest & signature",
            "IOS",
            "ios.privacy_manifest",
            category="PRIVACY",
            status="DRAFT_BLOCKED",
            effective_from=None,
            source_url="https://developer.apple.com/support/third-party-SDK-requirements/",
        ),
        _r(
            "RULE-IOS-005",
            "Missing purpose strings",
            "IOS",
            "ios.purpose_strings",
            category="PRIVACY",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-006",
            "Purpose string quality",
            "IOS",
            "ios.purpose_quality",
            category="POLICY",
            rule_type="POLICY_GUIDANCE",
            severity="MEDIUM",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-007",
            "App Transport Security weakened",
            "IOS",
            "ios.ats",
            category="SECURITY",
            rule_type="RECOMMENDATION",
            severity="MEDIUM",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-008",
            "Wrong distribution signing",
            "IOS",
            "ios.distribution_signing",
            category="BUILD",
            severity="CRITICAL",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-009",
            "Minimum OS deployment target",
            "IOS",
            "ios.required_sdk",
            status="DRAFT_BLOCKED",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-010",
            "Binary hardening indicators",
            "IOS",
            "ios.binary_hardening",
            category="SECURITY",
            rule_type="RECOMMENDATION",
            severity="LOW",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-011",
            "Embedded secrets",
            "IOS",
            "ios.secrets",
            category="SECURITY",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-012",
            "Known-vulnerable component",
            "IOS",
            "common.osv_lookup",
            category="SECURITY",
            severity="HIGH",
            effective_from=None,
            source_url="https://osv.dev/",
        ),
        _r(
            "RULE-IOS-013",
            "Export-compliance key present",
            "IOS",
            "ios.export_compliance",
            category="METADATA",
            rule_type="RECOMMENDATION",
            severity="LOW",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-014",
            "Bundle metadata sanity",
            "IOS",
            "ios.bundle_sanity",
            category="METADATA",
            effective_from=None,
            source_url=ios_src,
        ),
        _r(
            "RULE-IOS-015",
            "Source/Xcode-dependent validation",
            "IOS",
            "ios.macos_only",
            rule_type="MANUAL_CHECKLIST",
            severity="INFO",
            effective_from=None,
            source_url=ios_src,
        ),
        # Pending [VERIFY] Android rules (DRAFT_BLOCKED -> shown in Coverage as NOT_ASSESSED)
        _r(
            "RULE-AND-008",
            "Sensitive permission inventory",
            "ANDROID",
            "android.sensitive_permissions",
            rule_type="POLICY_GUIDANCE",
            severity="MEDIUM",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        _r(
            "RULE-AND-014",
            "SDK vs Data Safety consistency",
            "ANDROID",
            "android.data_safety_consistency",
            category="PRIVACY",
            rule_type="POLICY_GUIDANCE",
            severity="MEDIUM",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        # Cross-platform rules (RULE-XPL-001..009)
        _r(
            "RULE-XPL-001",
            "Privacy policy URL valid",
            "CROSS",
            "xpl.privacy_url",
            category="PRIVACY",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        _r(
            "RULE-XPL-002",
            "Declarations vs SDK/permission evidence",
            "CROSS",
            "xpl.declaration_correlation",
            category="PRIVACY",
            rule_type="POLICY_GUIDANCE",
            severity="MEDIUM",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        _r(
            "RULE-XPL-003",
            "Listing completeness & limits",
            "CROSS",
            "xpl.listing_limits",
            category="METADATA",
            severity="MEDIUM",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        _r(
            "RULE-XPL-004",
            "Placeholder text in listing",
            "CROSS",
            "xpl.listing_placeholder",
            category="METADATA",
            rule_type="RECOMMENDATION",
            severity="MEDIUM",
            effective_from=None,
        ),
        _r(
            "RULE-XPL-005",
            "Review access instructions",
            "CROSS",
            "xpl.review_access",
            category="METADATA",
            rule_type="MANUAL_CHECKLIST",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        _r(
            "RULE-XPL-006",
            "Ads/tracking SDK vs declaration",
            "CROSS",
            "xpl.ads_tracking_parity",
            category="PRIVACY",
            rule_type="POLICY_GUIDANCE",
            severity="MEDIUM",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        _r(
            "RULE-XPL-007",
            "Account deletion path",
            "CROSS",
            "xpl.account_deletion",
            category="PRIVACY",
            rule_type="MANUAL_CHECKLIST",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        _r(
            "RULE-XPL-008",
            "Cross-platform declaration parity",
            "CROSS",
            "xpl.cross_platform_parity",
            category="PRIVACY",
            rule_type="RECOMMENDATION",
            severity="LOW",
            status="DRAFT_BLOCKED",
            effective_from=None,
        ),
        _r(
            "RULE-XPL-009",
            "Release regression",
            "CROSS",
            "xpl.release_regression",
            category="BUILD",
            rule_type="RECOMMENDATION",
            severity="INFO",
            effective_from=None,
        ),
    ]
