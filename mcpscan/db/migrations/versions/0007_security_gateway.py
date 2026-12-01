"""Phase 14: MCP security gateway deployments, policies, and redacted audit events.

Revision ID: 0007_security_gateway
Revises: 0006_enterprise_alerting
Create Date: 2026-12-01
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_security_gateway"
down_revision: str | Sequence[str] | None = "0006_enterprise_alerting"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "mcp_gateways",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("environment", sa.String(length=32), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("failure_mode", sa.String(length=32), nullable=False),
        sa.Column("enrollment_token_hash", sa.String(length=64), nullable=True),
        sa.Column("enrollment_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("credential_hash", sa.String(length=64), nullable=True),
        sa.Column("credential_prefix", sa.String(length=16), nullable=True),
        sa.Column("upstream_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("credential_hash"),
        sa.UniqueConstraint("enrollment_token_hash"),
    )
    op.create_index("ix_mcp_gateways_org_id", "mcp_gateways", ["org_id"], unique=False)
    op.create_index("ix_mcp_gateways_org_status", "mcp_gateways", ["org_id", "status"], unique=False)

    op.create_table(
        "gateway_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("gateway_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("server_name", sa.String(length=256), nullable=True),
        sa.Column("tool_name", sa.String(length=256), nullable=True),
        sa.Column("min_risk_level", sa.String(length=32), nullable=True),
        sa.Column("capability", sa.String(length=64), nullable=True),
        sa.Column("approved_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("is_exception", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("reason", sa.String(length=512), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["gateway_id"], ["mcp_gateways.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_gateway_policies_org_id", "gateway_policies", ["org_id"], unique=False)
    op.create_index("ix_gateway_policies_gateway_id", "gateway_policies", ["gateway_id"], unique=False)
    op.create_index("ix_gateway_policies_org_enabled", "gateway_policies", ["org_id", "enabled"], unique=False)

    op.create_table(
        "gateway_audit_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("gateway_id", sa.String(length=36), nullable=False),
        sa.Column("request_id", sa.String(length=128), nullable=False),
        sa.Column("server_name", sa.String(length=256), nullable=False),
        sa.Column("tool_name", sa.String(length=256), nullable=True),
        sa.Column("method", sa.String(length=64), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=512), nullable=False),
        sa.Column("capability_summary", sa.String(length=256), nullable=False),
        sa.Column("redacted_args_summary", sa.Text(), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=True),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["gateway_id"], ["mcp_gateways.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_gateway_audit_events_org_id", "gateway_audit_events", ["org_id"], unique=False)
    op.create_index("ix_gateway_audit_events_gateway_id", "gateway_audit_events", ["gateway_id"], unique=False)
    op.create_index("ix_gateway_audit_events_decision", "gateway_audit_events", ["decision"], unique=False)
    op.create_index("ix_gateway_audit_org_ts", "gateway_audit_events", ["org_id", "event_timestamp"], unique=False)


def downgrade() -> None:
    op.drop_table("gateway_audit_events")
    op.drop_table("gateway_policies")
    op.drop_table("mcp_gateways")
