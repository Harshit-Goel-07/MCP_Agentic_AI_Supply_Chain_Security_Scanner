"""Add finding_suppressions table with expiry and audit support.

Revision ID: 0003_suppressions
Revises: 0002_async_jobs_and_diff
Create Date: 2026-11-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_suppressions"
down_revision: str | Sequence[str] | None = "0002_async_jobs_and_diff"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "finding_suppressions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("stable_id", sa.String(length=32), nullable=True),
        sa.Column("rule_id", sa.String(length=64), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_finding_suppressions_org_id", "finding_suppressions", ["org_id"], unique=False
    )
    op.create_index(
        "ix_finding_suppressions_rule_id", "finding_suppressions", ["rule_id"], unique=False
    )
    op.create_index(
        "ix_finding_suppressions_stable_id", "finding_suppressions", ["stable_id"], unique=False
    )
    op.create_index(
        "ix_suppressions_org_expires",
        "finding_suppressions",
        ["org_id", "expires_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("finding_suppressions")
