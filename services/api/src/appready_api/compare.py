"""Release-to-release scan comparison (FR-HST-002)."""

from __future__ import annotations

from dataclasses import dataclass

from appready_api.enums import SeverityEnum


@dataclass(frozen=True)
class FindingRef:
    fingerprint: str
    rule_id: str
    severity: SeverityEnum
    title: str


@dataclass(frozen=True)
class CompareResult:
    new_findings: tuple[FindingRef, ...]
    resolved_findings: tuple[FindingRef, ...]
    persistent_findings: tuple[FindingRef, ...]
    changed_severity: tuple[tuple[FindingRef, SeverityEnum, SeverityEnum], ...]
    rule_pack_changed: bool
    rule_pack_notice: str | None


def compare_scans(
    *,
    base_findings: list[FindingRef],
    head_findings: list[FindingRef],
    base_rule_pack_version: str,
    head_rule_pack_version: str,
) -> CompareResult:
    base_map = {f.fingerprint: f for f in base_findings}
    head_map = {f.fingerprint: f for f in head_findings}

    new_f = tuple(head_map[fp] for fp in sorted(set(head_map) - set(base_map)))
    resolved_f = tuple(base_map[fp] for fp in sorted(set(base_map) - set(head_map)))
    persistent_f: list[FindingRef] = []
    changed_sev: list[tuple[FindingRef, SeverityEnum, SeverityEnum]] = []

    for fp in sorted(set(base_map) & set(head_map)):
        bf = base_map[fp]
        hf = head_map[fp]
        persistent_f.append(hf)
        if bf.severity != hf.severity:
            changed_sev.append((hf, bf.severity, hf.severity))

    pack_changed = base_rule_pack_version != head_rule_pack_version
    notice = (
        f"Rule pack changed between scans ({base_rule_pack_version} -> {head_rule_pack_version}); "
        "new or resolved findings may be attributable to rule changes."
        if pack_changed
        else None
    )
    return CompareResult(
        new_findings=new_f,
        resolved_findings=resolved_f,
        persistent_findings=tuple(persistent_f),
        changed_severity=tuple(changed_sev),
        rule_pack_changed=pack_changed,
        rule_pack_notice=notice,
    )
