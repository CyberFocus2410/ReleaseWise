"""PostgreSQL schema models (architecture.md §5.1, §5.2, DEC-017).

Every tenant-owned table includes `org_id` (NOT NULL, FK to organizations.id)
and has PostgreSQL Row-Level Security enforced in Alembic migrations.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from appready_api.db.base import Base
from appready_api.enums import (
    ArtifactTypeEnum,
    BuildStatusEnum,
    CheckResultEnum,
    ConfidenceEnum,
    EvidenceTypeEnum,
    FindingSourceEnum,
    FindingStatusEnum,
    JobStatusEnum,
    PlatformEnum,
    RoleEnum,
    RulePlatformEnum,
    RuleTypeEnum,
    ScanStatusEnum,
    SeverityEnum,
)


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def _org_fk() -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )


def _created_at() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    plan: Mapped[str] = mapped_column(String(40), nullable=False, server_default="free")
    created_at: Mapped[datetime] = _created_at()


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    oidc_subject: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    created_at: Mapped[datetime] = _created_at()


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (
        UniqueConstraint("org_id", "user_id", name="uq_memberships_org_user"),
        CheckConstraint(
            f"role IN {tuple(r.value for r in RoleEnum)}",
            name="ck_memberships_role",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = _created_at()


class OrgSettings(Base):
    __tablename__ = "org_settings"
    __table_args__ = (
        CheckConstraint(
            "artifact_retention_days >= 0 AND artifact_retention_days <= 365",
            name="ck_org_settings_retention",
        ),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        primary_key=True,
    )
    artifact_retention_days: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="30"
    )
    # DEC-020: external lookups, AI explanations, telemetry default OFF
    osv_lookup_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    ai_explanation_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    telemetry_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    updated_at: Mapped[datetime] = _created_at()


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target: Mapped[str] = mapped_column(String(160), nullable=False)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default="{}"
    )
    at: Mapped[datetime] = _created_at()


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    platforms: Mapped[list[str]] = mapped_column(ARRAY(String(16)), nullable=False)
    framework: Mapped[str] = mapped_column(String(32), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    release_context: Mapped[str | None] = mapped_column(Text, nullable=True)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = _created_at()


class Release(Base):
    __tablename__ = "releases"
    __table_args__ = (UniqueConstraint("project_id", "label", name="uq_releases_project_label"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    label: Mapped[str] = mapped_column(String(80), nullable=False)
    created_at: Mapped[datetime] = _created_at()


class Build(Base):
    __tablename__ = "builds"
    __table_args__ = (
        CheckConstraint(
            f"platform IN {tuple(p.value for p in PlatformEnum)}",
            name="ck_builds_platform",
        ),
        CheckConstraint(
            f"artifact_type IN {tuple(a.value for a in ArtifactTypeEnum)}",
            name="ck_builds_artifact_type",
        ),
        CheckConstraint(
            f"status IN {tuple(s.value for s in BuildStatusEnum)}",
            name="ck_builds_status",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    release_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("releases.id", ondelete="SET NULL"), nullable=True
    )
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(16), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    intake_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    app_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = _created_at()


class DeclarationSet(Base):
    __tablename__ = "declaration_sets"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    questionnaire: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default="{}"
    )
    privacy_policy_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    data_safety: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    listing: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    form_factor: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = _created_at()


class RulePack(Base):
    __tablename__ = "rule_packs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    version: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    signed_by: Mapped[str] = mapped_column(String(120), nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    released_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Rule(Base):
    __tablename__ = "rules"
    __table_args__ = (
        UniqueConstraint("id", "pack_id", name="uq_rules_id_pack"),
        CheckConstraint(
            f"type IN {tuple(t.value for t in RuleTypeEnum)}",
            name="ck_rules_type",
        ),
        CheckConstraint(
            f"platform IN {tuple(p.value for p in RulePlatformEnum)}",
            name="ck_rules_platform",
        ),
        CheckConstraint(
            f"severity_default IN {tuple(s.value for s in SeverityEnum)}",
            name="ck_rules_severity_default",
        ),
    )

    pk_id: Mapped[uuid.UUID] = _uuid_pk()
    id: Mapped[str] = mapped_column(String(32), nullable=False)
    pack_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("rule_packs.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    evaluator_id: Mapped[str] = mapped_column(String(120), nullable=False)
    severity_default: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence_model: Mapped[str] = mapped_column(Text, nullable=False)
    effective_from: Mapped[date | None] = mapped_column(Date, nullable=True)
    effective_to: Mapped[date | None] = mapped_column(Date, nullable=True)
    last_verified_at: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)


class RuleSource(Base):
    __tablename__ = "rule_sources"

    id: Mapped[uuid.UUID] = _uuid_pk()
    rule_pk_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("rules.pk_id", ondelete="CASCADE"), nullable=False
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    section: Mapped[str] = mapped_column(String(255), nullable=False)
    published_at: Mapped[date | None] = mapped_column(Date, nullable=True)
    retrieved_at: Mapped[date] = mapped_column(Date, nullable=False)


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            f"status IN {tuple(s.value for s in ScanStatusEnum)}",
            name="ck_scans_status",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    build_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("builds.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    rule_pack_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("rule_packs.id"), nullable=False
    )
    engine_versions: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    canary_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    declaration_set_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("declaration_sets.id"), nullable=True
    )
    started_at: Mapped[datetime] = _created_at()
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EngineRun(Base):
    __tablename__ = "engine_runs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    engine: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    raw_output_object_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = _created_at()


class CheckResult(Base):
    """Per-rule outcome within a scan.

    NF-3 / DEC-003: `result` is NOT NULL with NO default; NOT_ASSESSED requires
    reason_code; ERROR requires error_code; NOT_APPLICABLE requires applicable_condition.
    """

    __tablename__ = "check_results"
    __table_args__ = (
        UniqueConstraint("scan_id", "rule_id", name="uq_check_results_scan_rule"),
        CheckConstraint(
            f"result IN {tuple(r.value for r in CheckResultEnum)}",
            name="ck_check_results_result_enum",
        ),
        CheckConstraint(
            "result <> 'NOT_ASSESSED' OR reason_code IS NOT NULL",
            name="ck_check_results_not_assessed_reason",
        ),
        CheckConstraint(
            "result <> 'ERROR' OR error_code IS NOT NULL",
            name="ck_check_results_error_code",
        ),
        CheckConstraint(
            "result <> 'NOT_APPLICABLE' OR applicable_condition IS NOT NULL",
            name="ck_check_results_not_applicable_condition",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_version: Mapped[int] = mapped_column(Integer, nullable=False)
    # CRITICAL: No default or server_default on result (NF-3)
    result: Mapped[str] = mapped_column(String(24), nullable=False)
    reason_code: Mapped[str | None] = mapped_column(String(48), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(48), nullable=True)
    applicable_condition: Mapped[str | None] = mapped_column(String(120), nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    created_at: Mapped[datetime] = _created_at()


class Evidence(Base):
    __tablename__ = "evidences"
    __table_args__ = (
        CheckConstraint(
            f"evidence_type IN {tuple(e.value for e in EvidenceTypeEnum)}",
            name="ck_evidences_type",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    check_result_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("check_results.id", ondelete="CASCADE"), nullable=False
    )
    evidence_type: Mapped[str] = mapped_column(String(24), nullable=False)
    location: Mapped[str] = mapped_column(Text, nullable=False)
    excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    blob_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    engine: Mapped[str] = mapped_column(String(64), nullable=False)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("project_id", "fingerprint", name="uq_findings_project_fingerprint"),
        CheckConstraint(
            f"source IN {tuple(s.value for s in FindingSourceEnum)}",
            name="ck_findings_source_no_ai",
        ),
        CheckConstraint(
            f"current_status IN {tuple(s.value for s in FindingStatusEnum)}",
            name="ck_findings_status",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    source: Mapped[str] = mapped_column(String(24), nullable=False)
    first_seen_scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id"), nullable=False
    )
    current_status: Mapped[str] = mapped_column(String(24), nullable=False)
    created_at: Mapped[datetime] = _created_at()


class FindingOccurrence(Base):
    __tablename__ = "finding_occurrences"
    __table_args__ = (
        CheckConstraint(
            f"severity IN {tuple(s.value for s in SeverityEnum)}",
            name="ck_finding_occurrences_severity",
        ),
        CheckConstraint(
            f"confidence IN {tuple(c.value for c in ConfidenceEnum)}",
            name="ck_finding_occurrences_confidence",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    check_result_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("check_results.id", ondelete="CASCADE"), nullable=False
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[str] = mapped_column(String(24), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)


class FindingStatusEvent(Base):
    __tablename__ = "finding_status_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    from_status: Mapped[str] = mapped_column(String(24), nullable=False)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    at: Mapped[datetime] = _created_at()


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    share_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = _created_at()


class EngineHealth(Base):
    __tablename__ = "engine_health"

    engine: Mapped[str] = mapped_column(String(64), primary_key=True)
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    last_canary_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")


class JobQueue(Base):
    __tablename__ = "job_queue"
    __table_args__ = (
        CheckConstraint(
            f"status IN {tuple(s.value for s in JobStatusEnum)}",
            name="ck_job_queue_status",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = _org_fk()
    job_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default="2")
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    locked_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = _created_at()


class AlertState(Base):
    """Persisted §7.5 alert dedup & delivery-retry state."""

    __tablename__ = "alert_states"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
