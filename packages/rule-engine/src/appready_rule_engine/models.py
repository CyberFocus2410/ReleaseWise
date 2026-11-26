"""Canonical Rule, Context, and CheckOutcome models (rules.md A.1, arch §3.6)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Any, Literal

from pydantic import BaseModel, Field

from appready_api.enums import (
    ArtifactTypeEnum,
    CheckResultEnum,
    ErrorCodeEnum,
    EvidenceTypeEnum,
    NotAssessedReasonEnum,
    PlatformEnum,
    RulePlatformEnum,
    RuleTypeEnum,
    SeverityEnum,
)


class RuleSourceDef(BaseModel):
    url: str = Field(min_length=1)
    section: str = Field(min_length=1)
    retrieved_at: date


class RuleRemediationDef(BaseModel):
    steps: list[str] = Field(min_length=1)
    verify: list[str] = Field(min_length=1)


class RuleFixturesDef(BaseModel):
    positive: str = Field(min_length=1)
    negative: str = Field(min_length=1)
    edge: list[str] = Field(min_length=1)


class RuleApplicabilityDef(BaseModel):
    stores: list[str]
    artifact_types: list[ArtifactTypeEnum]
    conditions: str = ""


class RuleDefinition(BaseModel):
    """Schema-validated rule definition from a signed Rule Pack (rules.md A.1)."""

    id: str = Field(pattern=r"^RULE-(AND|IOS|XPL)-\d{3}$")
    version: int = Field(ge=1)
    title: str = Field(min_length=1)
    type: RuleTypeEnum
    platform: RulePlatformEnum
    category: Literal["SECURITY", "PRIVACY", "POLICY", "FUNCTIONALITY", "METADATA", "BUILD"]
    status: Literal["ACTIVE", "DRAFT_BLOCKED", "RETIRED"]
    evaluator_id: str = Field(min_length=1)
    detection: Literal["DETERMINISTIC", "HEURISTIC", "DECLARATION_BASED", "MANUAL"]
    requires: list[str] = Field(default_factory=list)
    applicability: RuleApplicabilityDef
    effective_from: date | None = None
    effective_to: date | None = None
    severity_default: SeverityEnum
    confidence_model: str = Field(min_length=1)
    sources: list[RuleSourceDef] = Field(min_length=1)
    last_verified_at: date
    verification_sla_days: int = Field(default=90, ge=1)
    limitations: str = Field(min_length=1)
    remediation: RuleRemediationDef
    fixtures: RuleFixturesDef
    expected: dict[str, Any]
    owner: str = Field(min_length=1)


@dataclass(frozen=True)
class EvidenceItem:
    evidence_type: EvidenceTypeEnum
    location: str
    value: str
    engine: str


@dataclass(frozen=True)
class CheckOutcome:
    """Explicit 5-state check result (DEC-003). Never defaulted to PASSED."""

    result: CheckResultEnum
    summary: str
    reason_code: NotAssessedReasonEnum | None = None
    error_code: ErrorCodeEnum | None = None
    applicable_condition: str | None = None
    evidence: tuple[EvidenceItem, ...] = ()
    stale: bool = False

    def __post_init__(self) -> None:
        if self.result is CheckResultEnum.NOT_ASSESSED and self.reason_code is None:
            raise ValueError("NOT_ASSESSED outcome requires reason_code")
        if self.result is CheckResultEnum.ERROR and self.error_code is None:
            raise ValueError("ERROR outcome requires error_code")
        if self.result is CheckResultEnum.NOT_APPLICABLE and not self.applicable_condition:
            raise ValueError("NOT_APPLICABLE outcome requires applicable_condition")


@dataclass(frozen=True)
class RuleEvalContext:
    platform: PlatformEnum
    artifact_type: ArtifactTypeEnum
    evidence: dict[str, Any]
    declarations: dict[str, Any] = field(default_factory=dict)
    today: date = field(default_factory=date.today)
