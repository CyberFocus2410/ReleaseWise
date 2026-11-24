"""Conservative privacy & SDK disclosure correlation (FR-PRV-003..005, RULE-XPL-002/006)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import StrEnum


class CorrelationOutcome(StrEnum):
    CONSISTENT = "CONSISTENT"
    VERIFICATION_REQUESTED = "VERIFICATION_REQUESTED"
    POTENTIAL_INCONSISTENCY = "POTENTIAL_INCONSISTENCY"
    NOT_ASSESSED = "NOT_ASSESSED"


@dataclass(frozen=True)
class SdkKbEntry:
    sdk_id: str
    vendor: str
    source_url: str
    last_verified_at: date
    potential_data_types: tuple[str, ...]
    is_ads_or_analytics: bool


@dataclass(frozen=True)
class CorrelationFinding:
    sdk_id: str
    outcome: CorrelationOutcome
    message: str
    needs_review: bool


def correlate_sdk_declarations(
    *,
    detected_sdks: list[str],
    kb: dict[str, SdkKbEntry],
    declared_data_types: set[str],
    declared_no_ads_or_tracking: bool,
) -> list[CorrelationFinding]:
    """Compare detected SDKs against declarations using verified KB entries only.

    Missing KB entries are marked 'unclassified' under Needs review (never assumed benign).
    Wording obeys Design.md §8.2 (never 'you are collecting' or 'violates').
    """
    results: list[CorrelationFinding] = []
    for sdk_id in detected_sdks:
        entry = kb.get(sdk_id)
        if entry is None:
            results.append(
                CorrelationFinding(
                    sdk_id=sdk_id,
                    outcome=CorrelationOutcome.NOT_ASSESSED,
                    message=(
                        f"Detected unclassified SDK '{sdk_id}'; verify its data practices "
                        "manually."
                    ),
                    needs_review=True,
                )
            )
            continue

        if entry.is_ads_or_analytics and declared_no_ads_or_tracking:
            results.append(
                CorrelationFinding(
                    sdk_id=sdk_id,
                    outcome=CorrelationOutcome.POTENTIAL_INCONSISTENCY,
                    message=(
                        f"Detected {sdk_id} (ads/analytics SDK); verify whether your "
                        "'no ads or tracking' declaration covers this SDK."
                    ),
                    needs_review=True,
                )
            )
            continue

        undeclared = [dt for dt in entry.potential_data_types if dt not in declared_data_types]
        if undeclared:
            results.append(
                CorrelationFinding(
                    sdk_id=sdk_id,
                    outcome=CorrelationOutcome.VERIFICATION_REQUESTED,
                    message=(
                        f"Detected {sdk_id}; verify whether your declaration covers "
                        f"{', '.join(undeclared)}."
                    ),
                    needs_review=True,
                )
            )
        else:
            results.append(
                CorrelationFinding(
                    sdk_id=sdk_id,
                    outcome=CorrelationOutcome.CONSISTENT,
                    message=f"No conflict found for {sdk_id} against current declarations.",
                    needs_review=False,
                )
            )
    return results
