"""Create read-only appready_ai DB role that cannot write findings (FT-3, DEC-014).

Revision ID: 0003_ai_readonly_role
Revises: 0002_membership_self_select
Create Date: 2026-12-01
"""

from __future__ import annotations

from alembic import op

revision = "0003_ai_readonly_role"
down_revision = "0002_membership_self_select"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'appready_ai') THEN
                CREATE ROLE appready_ai LOGIN PASSWORD 'appready_ai_dev' NOBYPASSRLS NOSUPERUSER;
            END IF;
        END$$;
        """
    )
    op.execute("GRANT USAGE ON SCHEMA public TO appready_ai;")
    op.execute(
        "GRANT SELECT ON findings, finding_occurrences, rules, rule_sources TO appready_ai;"
    )


def downgrade() -> None:
    op.execute(
        "REVOKE SELECT ON findings, finding_occurrences, rules, rule_sources FROM appready_ai;"
    )
