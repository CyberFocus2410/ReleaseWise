"""Scan orchestration finalizer, fingerprints, dedup, and integrity invariant (FR-SCN, FR-FND)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from appready_api.enums import (
    CheckResultEnum,
    FindingStatusEnum,
    PlatformEnum,
    ScanStatusEnum,
)
from appready_rule_engine.models import CheckOutcome


def compute_scan_status(
    outcomes: list[CheckOutcome],
    *,
    expected_applicable_count: int,
    engine_failed: bool = False,
) -> ScanStatusEnum:
    """Compute final scan status (FR-SCN-006).

    Never returns COMPLETE if any check is missing, NOT_ASSESSED, or ERROR.
    """
    if engine_failed or len(outcomes) != expected_applicable_count:
        return ScanStatusEnum.FAILED
    has_gap = any(
        o.result in (CheckResultEnum.NOT_ASSESSED, CheckResultEnum.ERROR) for o in outcomes
    )
    if has_gap:
        return ScanStatusEnum.COMPLETE_WITH_GAPS
    return ScanStatusEnum.COMPLETE


def verify_scan_integrity(check_result_count: int, applicable_rule_count: int) -> bool:
    """Continuous integrity invariant (architecture.md §7.5)."""
    return check_result_count == applicable_rule_count


def compute_finding_fingerprint(
    *,
    rule_id: str,
    platform: PlatformEnum,
    location: str,
    evidence_key: str,
) -> str:
    """Stable finding fingerprint across builds (FR-FND-002)."""
    norm_loc = location.strip().lower()
    raw = f"{rule_id}|{platform.value}|{norm_loc}|{evidence_key.strip()}"
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class MergedFinding:
    fingerprint: str
    rule_id: str
    platform: PlatformEnum
    evidence_items: list[dict[str, str]]


def deduplicate_findings(items: list[MergedFinding]) -> list[MergedFinding]:
    """Merge identical fingerprints within a scan while keeping all evidence (FR-FND-003)."""
    by_fp: dict[str, MergedFinding] = {}
    for item in items:
        if item.fingerprint not in by_fp:
            by_fp[item.fingerprint] = MergedFinding(
                fingerprint=item.fingerprint,
                rule_id=item.rule_id,
                platform=item.platform,
                evidence_items=list(item.evidence_items),
            )
        else:
            by_fp[item.fingerprint].evidence_items.extend(item.evidence_items)
    return list(by_fp.values())


def validate_status_change(to_status: FindingStatusEnum, reason: str | None) -> None:
    """Enforce reason requirement for ACCEPTED_RISK and FALSE_POSITIVE (FR-FND-004)."""
    if to_status in (FindingStatusEnum.ACCEPTED_RISK, FindingStatusEnum.FALSE_POSITIVE) and (
        not reason or not reason.strip()
    ):
        raise ValueError(f"Status {to_status.value} requires a non-empty reason.")
