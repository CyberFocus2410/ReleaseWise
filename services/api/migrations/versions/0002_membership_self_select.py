"""Allow authenticated user to read their own memberships in /me under RLS.

Revision ID: 0002_membership_self_select
Revises: 0001_initial_schema
Create Date: 2026-11-29
"""

from __future__ import annotations

from alembic import op

revision = "0002_membership_self_select"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE POLICY memberships_self_select ON memberships
        FOR SELECT
        USING (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid);
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS memberships_self_select ON memberships;")
