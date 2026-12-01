"""Add async job state machine columns, idempotency key, and finding stable_id.

Revision ID: 0002_async_jobs_and_diff
Revises: 0001_initial_schema
Create Date: 2026-11-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_async_jobs_and_diff"
down_revision: str | Sequence[str] | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("scan_jobs") as batch_op:
        batch_op.add_column(sa.Column("progress", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3")
        )
        batch_op.add_column(sa.Column("idempotency_key", sa.String(length=128), nullable=True))
        batch_op.add_column(
            sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.add_column(
            sa.Column("scanner_version", sa.String(length=32), nullable=False, server_default="")
        )
        batch_op.add_column(sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_unique_constraint(
            "uq_scan_jobs_org_idempotency", ["org_id", "idempotency_key"]
        )

    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("stable_id", sa.String(length=32), nullable=False, server_default="")
        )
        batch_op.create_index("ix_findings_stable_id", ["stable_id"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_index("ix_findings_stable_id")
        batch_op.drop_column("stable_id")

    with op.batch_alter_table("scan_jobs") as batch_op:
        batch_op.drop_constraint("uq_scan_jobs_org_idempotency", type_="unique")
        batch_op.drop_column("expires_at")
        batch_op.drop_column("scanner_version")
        batch_op.drop_column("cancel_requested")
        batch_op.drop_column("idempotency_key")
        batch_op.drop_column("max_attempts")
        batch_op.drop_column("attempt_count")
        batch_op.drop_column("progress")
