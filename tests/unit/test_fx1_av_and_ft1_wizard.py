"""Tests for FX-1 (ClamAV memory EICAR + stale signatures) and FT-1 (declarations)."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest

from appready_api.privacy import CorrelationOutcome, SdkKbEntry, correlate_sdk_declarations
from appready_worker.av import AvEngineError, check_signature_freshness


def test_fx1_stale_clamav_signatures_raise_error() -> None:
    old_ver = "ClamAV 1.5.5/28000/Sun Jan 01 00:00:00 2025"
    with pytest.raises(AvEngineError) as exc_info:
        check_signature_freshness(old_ver, max_age_days=7, now=datetime(2026, 12, 1, tzinfo=UTC))
    assert exc_info.value.code == "ENGINE_CRASH"
    assert "stale" in exc_info.value.detail.lower()


def test_ft1_declaration_changes_privacy_correlation() -> None:
    kb = {
        "com.ads.sdk": SdkKbEntry(
            sdk_id="com.ads.sdk",
            vendor="Ads",
            source_url="https://example.com/ads",
            last_verified_at=date(2026, 11, 28),
            potential_data_types=("advertising_id",),
            is_ads_or_analytics=True,
        )
    }
    inconsistent = correlate_sdk_declarations(
        detected_sdks=["com.ads.sdk"],
        kb=kb,
        declared_data_types=set(),
        declared_no_ads_or_tracking=True,
    )
    assert inconsistent[0].outcome is CorrelationOutcome.POTENTIAL_INCONSISTENCY

    consistent = correlate_sdk_declarations(
        detected_sdks=["com.ads.sdk"],
        kb=kb,
        declared_data_types={"advertising_id"},
        declared_no_ads_or_tracking=False,
    )
    assert consistent[0].outcome is CorrelationOutcome.CONSISTENT
