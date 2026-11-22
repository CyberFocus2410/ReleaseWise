"""Pydantic v2 API schemas (rules.md B.3, FR-AUTH, FR-PRJ, FR-OPS-004)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from appready_api.enums import (
    ArtifactTypeEnum,
    BuildStatusEnum,
    CheckResultEnum,
    ConfidenceEnum,
    FindingStatusEnum,
    PlatformEnum,
    RoleEnum,
    RulePlatformEnum,
    RuleTypeEnum,
    ScanStatusEnum,
    SeverityEnum,
)


class LiveHealthResponse(BaseModel):
    status: Literal["ok"]


class OrgMembershipOut(BaseModel):
    org_id: uuid.UUID
    org_name: str
    role: RoleEnum


class MeResponse(BaseModel):
    user_id: uuid.UUID
    email: str
    mfa_enabled: bool
    organizations: list[OrgMembershipOut]


class ProjectCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    platforms: list[PlatformEnum]
    framework: Literal["NATIVE", "FLUTTER", "REACT_NATIVE", "OTHER"]
    category: str = Field(min_length=1, max_length=80)
    release_context: str | None = Field(default=None, max_length=2000)

    @field_validator("platforms")
    @classmethod
    def _require_non_empty_platforms(cls, v: list[PlatformEnum]) -> list[PlatformEnum]:
        if not v:
            raise ValueError("project.platform_required")
        # Deduplicate while preserving order
        return list(dict.fromkeys(v))


class ProjectUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    platforms: list[PlatformEnum] | None = None
    framework: Literal["NATIVE", "FLUTTER", "REACT_NATIVE", "OTHER"] | None = None
    category: str | None = Field(default=None, min_length=1, max_length=80)
    release_context: str | None = Field(default=None, max_length=2000)
    archived: bool | None = None


class ProjectDeleteRequest(BaseModel):
    confirm_name: str = Field(min_length=1, max_length=80)


class ProjectOut(BaseModel):
    id: uuid.UUID
    org_id: uuid.UUID
    name: str
    platforms: list[PlatformEnum]
    framework: str
    category: str
    release_context: str | None
    archived_at: datetime | None
    created_at: datetime


class ProjectListResponse(BaseModel):
    items: list[ProjectOut]
    next_cursor: str | None = None


class UploadSessionRequest(BaseModel):
    filename: str = Field(min_length=5, max_length=255)
    size_bytes: int = Field(gt=0, le=1024 * 1024 * 1024)
    sha256: str = Field(min_length=64, max_length=64)


class UploadSessionResponse(BaseModel):
    build_id: uuid.UUID
    object_key: str
    presigned_put_url: str
    duplicate_build_id: uuid.UUID | None = None


class BuildOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    platform: PlatformEnum
    artifact_type: ArtifactTypeEnum
    sha256: str
    size_bytes: int
    status: BuildStatusEnum
    intake_error_code: str | None
    created_at: datetime


class BuildListResponse(BaseModel):
    items: list[BuildOut]
    next_cursor: str | None = None


class PlatformStatusOut(BaseModel):
    platform: PlatformEnum
    available: bool
    reason: str | None = None


class ReadinessStatusResponse(BaseModel):
    ready: bool
    rulepack_loaded: bool
    platforms: list[PlatformStatusOut]
    failing_components: list[str]


class DeclarationUpsertRequest(BaseModel):
    questionnaire: dict[str, object] = Field(default_factory=dict)
    privacy_policy_url: str | None = None
    data_safety: dict[str, object] = Field(default_factory=dict)
    listing: dict[str, object] = Field(default_factory=dict)
    form_factor: str | None = None


class DeclarationOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    version: int
    privacy_policy_url: str | None
    form_factor: str | None
    created_at: datetime


class ScanStartRequest(BaseModel):
    declaration_set_id: uuid.UUID | None = None


class ScanPreconditionItem(BaseModel):
    rule_id: str
    will_be_not_assessed: bool
    reason: str | None = None


class ScanStartResponse(BaseModel):
    scan_id: uuid.UUID | None = None
    status: ScanStatusEnum | None = None
    dry_run: bool = False
    preconditions: list[ScanPreconditionItem] = Field(default_factory=list)


class ScanOut(BaseModel):
    id: uuid.UUID
    build_id: uuid.UUID
    status: ScanStatusEnum
    rule_pack_id: uuid.UUID
    engine_versions: dict[str, str]
    canary_snapshot: dict[str, str]
    started_at: datetime
    finished_at: datetime | None


class CheckResultOut(BaseModel):
    id: uuid.UUID
    rule_id: str
    rule_version: int
    result: CheckResultEnum
    reason_code: str | None
    error_code: str | None
    applicable_condition: str | None


class FindingOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    fingerprint: str
    rule_id: str
    platform: PlatformEnum
    category: str
    current_status: FindingStatusEnum
    severity: SeverityEnum | None = None
    confidence: ConfidenceEnum | None = None
    summary: str | None = None


class FindingStatusPatchRequest(BaseModel):
    status: FindingStatusEnum
    reason: str | None = None


class RuleMetadataOut(BaseModel):
    id: str
    version: int
    title: str
    type: RuleTypeEnum
    platform: RulePlatformEnum
    status: str
    severity_default: SeverityEnum
    effective_from: str | None
    last_verified_at: str
    stale: bool


class OrgSettingsOut(BaseModel):
    org_id: uuid.UUID
    artifact_retention_days: int
    osv_lookup_enabled: bool
    ai_explanation_enabled: bool
    telemetry_enabled: bool


class OrgSettingsPatchRequest(BaseModel):
    artifact_retention_days: int | None = Field(default=None, ge=0, le=365)
    osv_lookup_enabled: bool | None = None
    ai_explanation_enabled: bool | None = None
    telemetry_enabled: bool | None = None


class AuditEventOut(BaseModel):
    id: uuid.UUID
    actor_id: uuid.UUID | None
    action: str
    target: str
    at: datetime


class ReportCreateRequest(BaseModel):
    format: Literal["JSON", "HTML", "PDF"]


class ReportOut(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    format: str
    checksum: str
    created_at: datetime
    content_preview: str | None = None


class CompareOut(BaseModel):
    new_count: int
    resolved_count: int
    persistent_count: int
    changed_severity_count: int
    rule_pack_changed: bool
    rule_pack_notice: str | None = None
