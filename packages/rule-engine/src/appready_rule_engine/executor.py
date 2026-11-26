"""Total-function rule executor (architecture.md §3.6, rules.md A.1 & B.2 NF-3)."""

from __future__ import annotations

from collections.abc import Callable

from appready_api.enums import CheckResultEnum, ErrorCodeEnum, NotAssessedReasonEnum
from appready_rule_engine.models import CheckOutcome, RuleDefinition, RuleEvalContext

EvaluatorFn = Callable[[RuleDefinition, RuleEvalContext], CheckOutcome]


class EvaluatorContractError(RuntimeError):
    """Raised when an evaluator violates its contract (e.g. returns None)."""


def _is_stale(rule: RuleDefinition, ctx: RuleEvalContext) -> bool:
    return (ctx.today - rule.last_verified_at).days > rule.verification_sla_days


def _has_required_input(key: str, ctx: RuleEvalContext) -> bool:
    if key.startswith("ctx."):
        sub = key.removeprefix("ctx.")
        return ctx.declarations.get(sub) is not None
    return ctx.evidence.get(key) is not None


def execute_rule(
    rule: RuleDefinition,
    ctx: RuleEvalContext,
    evaluator: EvaluatorFn,
    *,
    strict_contract: bool = False,
) -> CheckOutcome:
    """Execute a single rule with total-function guarantees.

    - Inactive (`DRAFT_BLOCKED` / `RETIRED`) rules never execute -> NOT_APPLICABLE.
    - Future `effective_from` -> NOT_ASSESSED: RULE_NOT_YET_EFFECTIVE.
    - Missing required inputs -> NOT_ASSESSED: INPUT_MISSING.
    - Evaluator returning None -> EvaluatorContractError (if strict_contract) or ERROR.
    - TimeoutError -> ERROR: ENGINE_TIMEOUT.
    - Any other Exception -> ERROR: RULE_EVAL_EXCEPTION.
    """
    stale = _is_stale(rule, ctx)

    if rule.status != "ACTIVE":
        return CheckOutcome(
            result=CheckResultEnum.NOT_APPLICABLE,
            applicable_condition=f"rule_status:{rule.status}",
            summary=f"Rule {rule.id} is {rule.status} and did not execute.",
            stale=stale,
        )

    if ctx.artifact_type not in rule.applicability.artifact_types:
        return CheckOutcome(
            result=CheckResultEnum.NOT_APPLICABLE,
            applicable_condition=f"artifact_type:{ctx.artifact_type.value}",
            summary=f"Rule {rule.id} does not apply to {ctx.artifact_type.value}.",
            stale=stale,
        )

    if rule.effective_from is not None and ctx.today < rule.effective_from:
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.RULE_NOT_YET_EFFECTIVE,
            summary=(
                f"Rule {rule.id} takes effect on {rule.effective_from.isoformat()}; "
                "not assessed as a failure."
            ),
            stale=stale,
        )

    missing = [req for req in rule.requires if not _has_required_input(req, ctx)]
    if missing:
        return CheckOutcome(
            result=CheckResultEnum.NOT_ASSESSED,
            reason_code=NotAssessedReasonEnum.INPUT_MISSING,
            summary=f"Not assessed: missing required input(s): {', '.join(missing)}.",
            stale=stale,
        )

    try:
        outcome = evaluator(rule, ctx)
    except TimeoutError:
        return CheckOutcome(
            result=CheckResultEnum.ERROR,
            error_code=ErrorCodeEnum.ENGINE_TIMEOUT,
            summary=f"Rule {rule.id} timed out; marked as an error, not as passed.",
            stale=stale,
        )
    except Exception as exc:
        return CheckOutcome(
            result=CheckResultEnum.ERROR,
            error_code=ErrorCodeEnum.RULE_EVAL_EXCEPTION,
            summary=f"Rule {rule.id} raised an evaluation error: {exc}",
            stale=stale,
        )

    if outcome is None:
        if strict_contract:
            raise EvaluatorContractError(f"Evaluator for {rule.id} returned None")
        return CheckOutcome(
            result=CheckResultEnum.ERROR,
            error_code=ErrorCodeEnum.RULE_EVAL_EXCEPTION,
            summary=f"Evaluator for {rule.id} returned None (contract violation).",
            stale=stale,
        )

    return CheckOutcome(
        result=outcome.result,
        summary=outcome.summary,
        reason_code=outcome.reason_code,
        error_code=outcome.error_code,
        applicable_condition=outcome.applicable_condition,
        evidence=outcome.evidence,
        stale=stale,
    )
