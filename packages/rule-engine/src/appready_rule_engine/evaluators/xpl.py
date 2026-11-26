"""Cross-platform rule evaluators (RULE-XPL-004, RULE-XPL-009)."""

from __future__ import annotations

import re

from appready_api.enums import CheckResultEnum, NotAssessedReasonEnum
from appready_rule_engine.models import CheckOutcome, RuleDefinition, RuleEvalContext

_PLACEHOLDER_RE = re.compile(r"\b(lorem|todo|test|sample)\b", re.IGNORECASE)


def eval_xpl_listing_placeholder(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    listing = ctx.declarations.get("listing")
    if not isinstance(listing, dict) or not listing:
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.INPUT_MISSING,
            summary="Store listing metadata not provided; cannot check for placeholder text.",
        )
    hits: list[str] = []
    for k, v in listing.items():
        if isinstance(v, str) and _PLACEHOLDER_RE.search(v):
            hits.append(k)
    if hits:
        joined = ", ".join(hits)
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"Placeholder text (lorem/todo/test/sample) found in listing: {joined}.",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary="No placeholder text detected in store listing fields.",
    )


def eval_xpl_release_regression(rule: RuleDefinition, ctx: RuleEvalContext) -> CheckOutcome:
    prev = ctx.declarations.get("previous_high_critical_count")
    curr = ctx.declarations.get("current_high_critical_count")
    if prev is None or curr is None:
        return CheckOutcome(
            result=CheckResultEnum.NOT_APPLICABLE,
            applicable_condition="no previous scan for comparison",
            summary="No previous scan baseline available for release regression comparison.",
        )
    if int(curr) > int(prev):
        return CheckOutcome(
            result=CheckResultEnum.FAILED,
            summary=f"Release regression: high/critical findings increased from {prev} to {curr}.",
        )
    return CheckOutcome(
        result=CheckResultEnum.PASSED,
        summary=f"No high/critical release regression ({curr} <= {prev}).",
    )
