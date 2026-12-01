"""Phase 13: alert correlation, history, notification preferences, channels, and deliveries.

Revision ID: 0006_enterprise_alerting
Revises: 0005_remediation_identity_alerts
Create Date: 2026-12-01
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_enterprise_alerting"
down_revision: str | Sequence[str] | None = "0005_remediation_identity_alerts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("security_alerts") as batch:
        batch.add_column(sa.Column("correlation_key", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("suppressed_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("suppressed_until", sa.DateTime(timezone=True), nullable=True))
        batch.create_index("ix_security_alerts_correlation_key", ["correlation_key"], unique=False)

    op.create_table(
        "alert_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=True),
        sa.Column("to_status", sa.String(length=32), nullable=True),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("actor_label", sa.String(length=160), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("metadata_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_history_alert_id", "alert_history", ["alert_id"], unique=False)
    op.create_index("ix_alert_history_alert_created", "alert_history", ["alert_id", "created_at"], unique=False)
    op.create_index("ix_alert_history_org_id", "alert_history", ["org_id"], unique=False)

    op.create_table(
        "org_notification_preferences",
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("notifications_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("min_severity", sa.String(length=32), nullable=False, server_default="high"),
        sa.Column("digest_mode", sa.String(length=32), nullable=False, server_default="immediate"),
        sa.Column("notify_on_events_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("updated_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["updated_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("org_id"),
    )

    op.create_table(
        "notification_channels",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("channel_type", sa.String(length=32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("min_severity", sa.String(length=32), nullable=False, server_default="high"),
        sa.Column("event_types_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("config_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("secret_ciphertext", sa.Text(), nullable=True),
        sa.Column("secret_preview", sa.String(length=32), nullable=True),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_notif_channels_org_id", "notification_channels", ["org_id"], unique=False)
    op.create_index("ix_notif_channels_org_enabled", "notification_channels", ["org_id", "enabled"], unique=False)

    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=True),
        sa.Column("channel_id", sa.String(length=36), nullable=False),
        sa.Column("channel_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["channel_id"], ["notification_channels.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_notif_deliveries_org_id", "notification_deliveries", ["org_id"], unique=False)
    op.create_index("ix_notif_deliveries_org_status", "notification_deliveries", ["org_id", "status"], unique=False)
    op.create_index("ix_notif_deliveries_alert_id", "notification_deliveries", ["alert_id"], unique=False)
    op.create_index("ix_notif_deliveries_channel_id", "notification_deliveries", ["channel_id"], unique=False)


def downgrade() -> None:
    op.drop_table("notification_deliveries")
    op.drop_table("notification_channels")
    op.drop_table("org_notification_preferences")
    op.drop_table("alert_history")

    with op.batch_alter_table("security_alerts") as batch:
        batch.drop_index("ix_security_alerts_correlation_key")
        batch.drop_column("suppressed_until")
        batch.drop_column("suppressed_at")
        batch.drop_column("last_seen_at")
        batch.drop_column("occurrence_count")
        batch.drop_column("correlation_key")
