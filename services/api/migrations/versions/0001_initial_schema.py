"""Initial schema with tenant RLS policies and zero-fallback constraints.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None

TENANT_TABLES = (
    "memberships",
    "org_settings",
    "audit_events",
    "projects",
    "releases",
    "builds",
    "declaration_sets",
    "scans",
    "engine_runs",
    "check_results",
    "evidences",
    "findings",
    "finding_occurrences",
    "finding_status_events",
    "reports",
    "job_queue",
)


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("plan", sa.String(40), nullable=False, server_default="free"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )

    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("email", sa.String(320), nullable=False, unique=True),
        sa.Column("oidc_subject", sa.String(255), nullable=False, unique=True),
        sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )

    op.create_table(
        "memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("org_id", "user_id", name="uq_memberships_org_user"),
        sa.CheckConstraint(
            "role IN ('OWNER', 'ADMIN', 'MEMBER', 'VIEWER')", name="ck_memberships_role"
        ),
    )
    op.create_index("ix_memberships_org_id", "memberships", ["org_id"])

    op.create_table(
        "org_settings",
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("artifact_retention_days", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("osv_lookup_enabled", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("ai_explanation_enabled", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("telemetry_enabled", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint(
            "artifact_retention_days >= 0 AND artifact_retention_days <= 365",
            name="ck_org_settings_retention",
        ),
    )

    op.create_table(
        "audit_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(80), nullable=False),
        sa.Column("target", sa.String(160), nullable=False),
        sa.Column("ip_hash", sa.String(64), nullable=True),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_audit_events_org_id", "audit_events", ["org_id"])

    op.create_table(
        "projects",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("platforms", postgresql.ARRAY(sa.String(16)), nullable=False),
        sa.Column("framework", sa.String(32), nullable=False),
        sa.Column("category", sa.String(80), nullable=False),
        sa.Column("release_context", sa.Text(), nullable=True),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index("ix_projects_org_id", "projects", ["org_id"])

    op.create_table(
        "releases",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("label", sa.String(80), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("project_id", "label", name="uq_releases_project_label"),
    )
    op.create_index("ix_releases_org_id", "releases", ["org_id"])

    op.create_table(
        "builds",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "release_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("releases.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("platform", sa.String(16), nullable=False),
        sa.Column("artifact_type", sa.String(16), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("intake_error_code", sa.String(64), nullable=True),
        sa.Column("app_id", sa.String(255), nullable=True),
        sa.Column("version_name", sa.String(64), nullable=True),
        sa.Column("version_code", sa.String(64), nullable=True),
        sa.Column("object_key", sa.String(512), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint("platform IN ('ANDROID', 'IOS')", name="ck_builds_platform"),
        sa.CheckConstraint(
            "artifact_type IN ('APK', 'AAB', 'IPA')", name="ck_builds_artifact_type"
        ),
        sa.CheckConstraint(
            "status IN ('UPLOADING', 'VALIDATING', 'READY', 'REJECTED')",
            name="ck_builds_status",
        ),
    )
    op.create_index("ix_builds_org_id", "builds", ["org_id"])

    op.create_table(
        "declaration_sets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("questionnaire", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("privacy_policy_url", sa.Text(), nullable=True),
        sa.Column("data_safety", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("listing", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("form_factor", sa.String(32), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index("ix_declaration_sets_org_id", "declaration_sets", ["org_id"])

    op.create_table(
        "rule_packs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("version", sa.String(64), nullable=False, unique=True),
        sa.Column("signed_by", sa.String(120), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "rules",
        sa.Column("pk_id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("id", sa.String(32), nullable=False),
        sa.Column(
            "pack_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("rule_packs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("type", sa.String(32), nullable=False),
        sa.Column("platform", sa.String(16), nullable=False),
        sa.Column("evaluator_id", sa.String(120), nullable=False),
        sa.Column("severity_default", sa.String(16), nullable=False),
        sa.Column("confidence_model", sa.Text(), nullable=False),
        sa.Column("effective_from", sa.Date(), nullable=True),
        sa.Column("effective_to", sa.Date(), nullable=True),
        sa.Column("last_verified_at", sa.Date(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.UniqueConstraint("id", "pack_id", name="uq_rules_id_pack"),
        sa.CheckConstraint(
            "type IN ('MANDATORY_TECHNICAL', 'POLICY_GUIDANCE', 'RECOMMENDATION', "
            "'MANUAL_CHECKLIST')",
            name="ck_rules_type",
        ),
        sa.CheckConstraint("platform IN ('ANDROID', 'IOS', 'CROSS')", name="ck_rules_platform"),
        sa.CheckConstraint(
            "severity_default IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')",
            name="ck_rules_severity_default",
        ),
    )

    op.create_table(
        "rule_sources",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "rule_pk_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("rules.pk_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("section", sa.String(255), nullable=False),
        sa.Column("published_at", sa.Date(), nullable=True),
        sa.Column("retrieved_at", sa.Date(), nullable=False),
    )

    op.create_table(
        "scans",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "build_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("builds.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column(
            "rule_pack_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("rule_packs.id"),
            nullable=False,
        ),
        sa.Column("engine_versions", postgresql.JSONB(), nullable=False),
        sa.Column("canary_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column(
            "declaration_set_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("declaration_sets.id"),
            nullable=True,
        ),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('QUEUED', 'VALIDATING', 'RUNNING', 'COMPLETE', "
            "'COMPLETE_WITH_GAPS', 'FAILED', 'CANCELLED')",
            name="ck_scans_status",
        ),
    )
    op.create_index("ix_scans_org_id", "scans", ["org_id"])

    op.create_table(
        "engine_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("engine", sa.String(64), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("raw_output_object_key", sa.String(512), nullable=True),
        sa.Column("error_code", sa.String(64), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index("ix_engine_runs_org_id", "engine_runs", ["org_id"])

    op.create_table(
        "check_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("rule_id", sa.String(32), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("result", sa.String(24), nullable=False),
        sa.Column("reason_code", sa.String(48), nullable=True),
        sa.Column("error_code", sa.String(48), nullable=True),
        sa.Column("applicable_condition", sa.String(120), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("scan_id", "rule_id", name="uq_check_results_scan_rule"),
        sa.CheckConstraint(
            "result IN ('PASSED', 'FAILED', 'NOT_ASSESSED', 'NOT_APPLICABLE', 'ERROR')",
            name="ck_check_results_result_enum",
        ),
        sa.CheckConstraint(
            "result <> 'NOT_ASSESSED' OR reason_code IS NOT NULL",
            name="ck_check_results_not_assessed_reason",
        ),
        sa.CheckConstraint(
            "result <> 'ERROR' OR error_code IS NOT NULL",
            name="ck_check_results_error_code",
        ),
        sa.CheckConstraint(
            "result <> 'NOT_APPLICABLE' OR applicable_condition IS NOT NULL",
            name="ck_check_results_not_applicable_condition",
        ),
    )
    op.create_index("ix_check_results_org_id", "check_results", ["org_id"])

    op.create_table(
        "evidences",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "check_result_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("check_results.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("evidence_type", sa.String(24), nullable=False),
        sa.Column("location", sa.Text(), nullable=False),
        sa.Column("excerpt", sa.Text(), nullable=False),
        sa.Column("blob_key", sa.String(512), nullable=True),
        sa.Column("engine", sa.String(64), nullable=False),
        sa.CheckConstraint(
            "evidence_type IN ('STATIC', 'DYNAMIC', 'DECLARATION', 'METADATA', "
            "'MANUAL', 'EXTERNAL_TOOL')",
            name="ck_evidences_type",
        ),
    )
    op.create_index("ix_evidences_org_id", "evidences", ["org_id"])

    op.create_table(
        "findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("fingerprint", sa.String(128), nullable=False),
        sa.Column("rule_id", sa.String(32), nullable=False),
        sa.Column("platform", sa.String(16), nullable=False),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column("source", sa.String(24), nullable=False),
        sa.Column(
            "first_seen_scan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scans.id"),
            nullable=False,
        ),
        sa.Column("current_status", sa.String(24), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("project_id", "fingerprint", name="uq_findings_project_fingerprint"),
        sa.CheckConstraint(
            "source IN ('RULE', 'DECLARATION', 'MANUAL')",
            name="ck_findings_source_no_ai",
        ),
        sa.CheckConstraint(
            "current_status IN ('OPEN', 'ACCEPTED_RISK', 'FIXED', 'FALSE_POSITIVE', "
            "'NEEDS_REVIEW')",
            name="ck_findings_status",
        ),
    )
    op.create_index("ix_findings_org_id", "findings", ["org_id"])

    op.create_table(
        "finding_occurrences",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "finding_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "check_result_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("check_results.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("confidence", sa.String(24), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("remediation", postgresql.JSONB(), nullable=False),
        sa.CheckConstraint(
            "severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')",
            name="ck_finding_occurrences_severity",
        ),
        sa.CheckConstraint(
            "confidence IN ('DETERMINISTIC', 'HIGH', 'MEDIUM', 'LOW')",
            name="ck_finding_occurrences_confidence",
        ),
    )
    op.create_index("ix_finding_occurrences_org_id", "finding_occurrences", ["org_id"])

    op.create_table(
        "finding_status_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "finding_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("from_status", sa.String(24), nullable=False),
        sa.Column("to_status", sa.String(24), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_finding_status_events_org_id", "finding_status_events", ["org_id"])

    op.create_table(
        "reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("format", sa.String(16), nullable=False),
        sa.Column("object_key", sa.String(512), nullable=False),
        sa.Column("checksum", sa.String(64), nullable=False),
        sa.Column("share_token_hash", sa.String(64), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index("ix_reports_org_id", "reports", ["org_id"])

    op.create_table(
        "engine_health",
        sa.Column("engine", sa.String(64), primary_key=True),
        sa.Column("platform", sa.String(16), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("last_canary_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False, server_default="{}"),
    )

    op.create_table(
        "job_queue",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("job_type", sa.String(32), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="2"),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("locked_by", sa.String(120), nullable=True),
        sa.Column("error_code", sa.String(64), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint(
            "status IN ('QUEUED', 'LEASED', 'RUNNING', 'SUCCEEDED', "
            "'FAILED_RETRYABLE', 'FAILED_FINAL')",
            name="ck_job_queue_status",
        ),
    )
    op.create_index("ix_job_queue_org_id", "job_queue", ["org_id"])

    # Non-superuser app role that cannot bypass RLS (DEC-017)
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'appready_app') THEN
                CREATE ROLE appready_app LOGIN PASSWORD 'appready_app_dev' NOBYPASSRLS NOSUPERUSER;
            END IF;
        END$$;
        """
    )
    op.execute("GRANT USAGE ON SCHEMA public TO appready_app;")
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO appready_app;"
    )

    for table in TENANT_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        op.execute(
            f"""
            CREATE POLICY {table}_tenant_isolation ON {table}
            USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
            WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
            """
        )


def downgrade() -> None:
    for table in reversed(TENANT_TABLES):
        op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    for table in (
        "job_queue",
        "engine_health",
        "reports",
        "finding_status_events",
        "finding_occurrences",
        "findings",
        "evidences",
        "check_results",
        "engine_runs",
        "scans",
        "rule_sources",
        "rules",
        "rule_packs",
        "declaration_sets",
        "builds",
        "releases",
        "projects",
        "audit_events",
        "org_settings",
        "memberships",
        "users",
        "organizations",
    ):
        op.drop_table(table)
