"""Evaluator registry mapping evaluator_id -> pure EvaluatorFn."""

from __future__ import annotations

from appready_rule_engine.evaluators import android, ios, osv, xpl
from appready_rule_engine.executor import EvaluatorFn

EVALUATOR_REGISTRY: dict[str, EvaluatorFn] = {
    "android.target_sdk": android.eval_android_target_sdk,
    "android.16kb_alignment": android.eval_android_16kb_alignment,
    "android.cleartext": android.eval_android_cleartext,
    "android.debuggable": android.eval_android_debuggable,
    "android.debug_cert": android.eval_android_debug_cert,
    "android.backup": android.eval_android_backup,
    "android.exported_components": android.eval_android_exported_components,
    "android.secrets": android.eval_android_secrets,
    "android.placeholder_id": android.eval_android_placeholder_id,
    "android.user_ca": android.eval_android_user_ca,
    "android.app_links": android.eval_android_app_links,
    "android.aab_structure": android.eval_android_aab_structure,
    "ios.required_sdk": ios.eval_ios_required_sdk,
    "ios.privacy_manifest": ios.eval_ios_privacy_manifest,
    "ios.required_reason_api": ios.eval_ios_required_reason_api,
    "ios.purpose_strings": ios.eval_ios_purpose_strings,
    "ios.purpose_quality": ios.eval_ios_purpose_quality,
    "ios.ats": ios.eval_ios_ats,
    "ios.distribution_signing": ios.eval_ios_distribution_signing,
    "ios.binary_hardening": ios.eval_ios_binary_hardening,
    "ios.secrets": ios.eval_ios_secrets,
    "ios.export_compliance": ios.eval_ios_export_compliance,
    "ios.bundle_sanity": ios.eval_ios_bundle_sanity,
    "ios.macos_only": ios.eval_ios_macos_only,
    "common.osv_lookup": osv.eval_osv_lookup,
    "xpl.listing_placeholder": xpl.eval_xpl_listing_placeholder,
    "xpl.release_regression": xpl.eval_xpl_release_regression,
}
