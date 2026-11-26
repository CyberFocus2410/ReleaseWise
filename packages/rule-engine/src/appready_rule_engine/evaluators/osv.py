"""OSV vulnerability lookup evaluator (RULE-AND-010, RULE-IOS-012, DEC-020, FX-3, FT-2)."""

from __future__ import annotations

from appready_api.enums import CheckResultEnum, EvidenceTypeEnum, NotAssessedReasonEnum
from appready_rule_engine.models import CheckOutcome, EvidenceItem, RuleDefinition, RuleEvalContext


def eval_osv_lookup(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    """Evaluate known-vulnerable bundled libraries via OSV (opt-in, DEC-020)."""
    if not ctx.declarations.get("osv_lookup_enabled", False):
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.INPUT_MISSING,
            summary="OSV vulnerability lookup disabled by your organisation.",
        )

    packages: list[dict[str, str]] = ctx.evidence.get("packages", [])
    if not packages:
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.INSUFFICIENT_IDENTIFIERS,
            summary="No versioned library identifiers found for OSV lookup.",
        )

    if ctx.evidence.get("osv_unavailable") is True:
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.INPUT_MISSING,
            summary="OSV vulnerability provider unreachable; marked not assessed.",
        )

    vulns: list[dict[str, str]] = ctx.evidence.get("osv_vulns", [])
    if vulns:
        ev = tuple(
            EvidenceItem(
                evidence_type=EvidenceTypeEnum.EXTERNAL_TOOL,
                location=f"{v.get('package', 'unknown')}@{v.get('version', '?')}",
                value=str(v.get("id", "OSV-VULN")),
                engine="OsvClient@1.0.0",
            )
            for v in vulns
        )
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"Detected {len(vulns)} known vulnerability(ies) via OSV.",
            evidence=ev,
        )

    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary=f"Checked {len(packages)} versioned package(s) against OSV; no known CVEs found.",
    )
