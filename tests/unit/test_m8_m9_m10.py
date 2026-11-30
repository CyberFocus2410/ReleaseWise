"""Unit & security tests for M8 orchestration, M9 SSRF/privacy, M10 reports/compare."""

from __future__ import annotations

import html
import json
from datetime import date

import httpx
import pytest

import copy_linter
from appready_api.compare import FindingRef, compare_scans
from appready_api.enums import (
    CheckResultEnum,
    FindingStatusEnum,
    NotAssessedReasonEnum,
    PlatformEnum,
    ScanStatusEnum,
    SeverityEnum,
)
from appready_api.orchestrator import (
    MergedFinding,
    compute_finding_fingerprint,
    compute_scan_status,
    deduplicate_findings,
    validate_status_change,
    verify_scan_integrity,
)
from appready_api.privacy import (
    CorrelationOutcome,
    SdkKbEntry,
    correlate_sdk_declarations,
)
from appready_api.reports import (
    MANDATORY_LIMITATIONS_BLOCK,
    ReportSnapshot,
    build_summary_counts,
    render_report_html,
    render_report_json,
    render_report_pdf_bytes,
)
from appready_api.ssrf import SsrfBlockedError, ssrf_safe_fetch, validate_url_target
from appready_rule_engine.models import CheckOutcome


def test_m8_orchestration_invariants_and_dedup() -> None:
    passed = CheckOutcome(CheckResultEnum.PASSED, "ok")
    gap = CheckOutcome(
        CheckResultEnum.NOT_ASSESSED,
        "missing",
        reason_code=NotAssessedReasonEnum.INPUT_MISSING,
    )
    assert (
        compute_scan_status([passed, passed], expected_applicable_count=2)
        is ScanStatusEnum.COMPLETE
    )
    assert (
        compute_scan_status([passed, gap], expected_applicable_count=2)
        is ScanStatusEnum.COMPLETE_WITH_GAPS
    )
    # Missing check -> FAILED (never silent partial COMPLETE)
    assert (
        compute_scan_status([passed], expected_applicable_count=2)
        is ScanStatusEnum.FAILED
    )
    assert verify_scan_integrity(2, 2)
    assert not verify_scan_integrity(1, 2)

    fp = compute_finding_fingerprint(
        rule_id="RULE-AND-001",
        platform=PlatformEnum.ANDROID,
        location="AndroidManifest.xml",
        evidence_key="35",
    )
    merged = deduplicate_findings(
        [
            MergedFinding(fp, "RULE-AND-001", PlatformEnum.ANDROID, [{"engine": "own"}]),
            MergedFinding(fp, "RULE-AND-001", PlatformEnum.ANDROID, [{"engine": "mobsf"}]),
        ]
    )
    assert len(merged) == 1
    assert len(merged[0].evidence_items) == 2

    with pytest.raises(ValueError):
        validate_status_change(FindingStatusEnum.ACCEPTED_RISK, "")
    validate_status_change(FindingStatusEnum.ACCEPTED_RISK, "Mitigated by WAF")


@pytest.mark.asyncio
async def test_m9_ssrf_corpus_and_privacy_correlation() -> None:
    # Private/loopback/metadata IPs blocked
    for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254"):
        with pytest.raises(SsrfBlockedError):
            validate_url_target(
                "https://policy.example.com/privacy",
                resolver=lambda _h, _p, target_ip=ip: [target_ip],
            )

    # HTTP scheme blocked
    with pytest.raises(SsrfBlockedError):
        validate_url_target(
            "http://policy.example.com/privacy",
            resolver=lambda _h, _p: ["93.184.216.34"],
        )

    # Redirect to metadata IP (DNS rebinding / open redirect) blocked
    def _redir_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://169.254.169.254/latest"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(_redir_handler))
    with pytest.raises(SsrfBlockedError):
        await ssrf_safe_fetch(
            "https://policy.example.com/privacy",
            resolver=lambda h, _p: ["169.254.169.254"] if "169.254" in h else ["93.184.216.34"],
            http_client=client,
        )
    await client.aclose()

    # Privacy correlation + copy linter
    kb = {
        "com.ads.sdk": SdkKbEntry(
            sdk_id="com.ads.sdk",
            vendor="ExampleAds",
            source_url="https://example.com/sdk-disclosure",
            last_verified_at=date(2026, 11, 28),
            potential_data_types=("advertising_id",),
            is_ads_or_analytics=True,
        )
    }
    corr = correlate_sdk_declarations(
        detected_sdks=["com.ads.sdk", "com.unknown.sdk"],
        kb=kb,
        declared_data_types=set(),
        declared_no_ads_or_tracking=True,
    )
    assert corr[0].outcome is CorrelationOutcome.POTENTIAL_INCONSISTENCY
    assert corr[1].outcome is CorrelationOutcome.NOT_ASSESSED
    for item in corr:
        assert copy_linter.scan_text("privacy_msg", item.message) == []


def test_m10_report_equivalence_limitations_and_compare() -> None:
    counts = build_summary_counts(
        [
            (CheckResultEnum.FAILED, SeverityEnum.HIGH),
            (CheckResultEnum.FAILED, SeverityEnum.MEDIUM),
            (CheckResultEnum.PASSED, None),
            (CheckResultEnum.NOT_ASSESSED, None),
        ]
    )
    snap = ReportSnapshot(
        project_name="Acme Notes",
        build_sha256="a" * 64,
        platform="ANDROID",
        artifact_type="APK",
        scan_status=ScanStatusEnum.COMPLETE_WITH_GAPS,
        rule_pack_version="2026.11.1",
        engine_versions={"AndroidManifestParser": "1.0.0"},
        canary_status="PASS",
        counts=counts,
        findings=[
            {
                "rule_id": "RULE-AND-001",
                "severity": "HIGH",
                "confidence": "DETERMINISTIC",
                "title": "Target API below 36",
            }
        ],
    )
    rj = json.loads(render_report_json(snap))
    rh = render_report_html(snap)
    rp = render_report_pdf_bytes(snap)

    # Equivalence + mandatory limitations block
    assert rj["summary"]["critical_findings"] == 1
    assert "data-count='critical'>1<" in rh
    assert b"Critical findings: 1" in rp
    assert MANDATORY_LIMITATIONS_BLOCK in rj["limitations"]
    assert MANDATORY_LIMITATIONS_BLOCK in html.unescape(rh)
    assert rp.startswith(b"%PDF-1.4")

    cmp = compare_scans(
        base_findings=[
            FindingRef("fp1", "RULE-AND-001", SeverityEnum.HIGH, "Old"),
            FindingRef("fp2", "RULE-AND-003", SeverityEnum.MEDIUM, "Persist"),
        ],
        head_findings=[
            FindingRef("fp2", "RULE-AND-003", SeverityEnum.HIGH, "Persist"),
            FindingRef("fp3", "RULE-AND-004", SeverityEnum.CRITICAL, "New"),
        ],
        base_rule_pack_version="2026.10.1",
        head_rule_pack_version="2026.11.1",
    )
    assert len(cmp.new_findings) == 1
    assert len(cmp.resolved_findings) == 1
    assert len(cmp.persistent_findings) == 1
    assert len(cmp.changed_severity) == 1
    assert cmp.rule_pack_changed is True
