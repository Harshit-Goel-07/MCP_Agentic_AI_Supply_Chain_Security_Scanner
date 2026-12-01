"""Phase 09.1 remediation: multi-agent server identity, v2 tool fingerprints, async scan link, and alerts.

Revision ID: 0005_remediation_identity_alerts
Revises: 0004_inventory_and_agents
Create Date: 2026-11-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_remediation_identity_alerts"
down_revision: str | Sequence[str] | None = "0004_inventory_and_agents"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("scan_jobs") as batch:
        batch.add_column(sa.Column("inventory_server_id", sa.String(length=36), nullable=True))
        batch.create_index("ix_scan_jobs_inventory_server_id", ["inventory_server_id"], unique=False)

    with op.batch_alter_table("mcp_servers") as batch:
        batch.drop_constraint("uq_mcp_server_org_name_client", type_="unique")
        batch.add_column(sa.Column("instance_key", sa.String(length=64), nullable=False, server_default="legacy"))
        batch.add_column(sa.Column("config_fingerprint", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("logical_group", sa.String(length=256), nullable=False, server_default=""))
        batch.create_index("ix_mcp_servers_instance_key", ["instance_key"], unique=False)
        batch.create_index("ix_mcp_servers_config_fingerprint", ["config_fingerprint"], unique=False)
        batch.create_index("ix_mcp_servers_logical_group", ["logical_group"], unique=False)
        batch.create_unique_constraint("uq_mcp_server_org_instance", ["org_id", "instance_key"])

    with op.batch_alter_table("mcp_tools") as batch:
        batch.add_column(sa.Column("title", sa.String(length=256), nullable=True))
        batch.add_column(sa.Column("fingerprint_version", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("output_schema_json", sa.Text(), nullable=False, server_default="{}"))
        batch.add_column(sa.Column("annotations_json", sa.Text(), nullable=False, server_default="{}"))

    with op.batch_alter_table("mcp_tool_versions") as batch:
        batch.add_column(sa.Column("fingerprint_version", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("title", sa.String(length=256), nullable=True))
        batch.add_column(sa.Column("output_schema_json", sa.Text(), nullable=False, server_default="{}"))
        batch.add_column(sa.Column("annotations_json", sa.Text(), nullable=False, server_default="{}"))

    op.create_table(
        "security_alerts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("server_id", sa.String(length=36), nullable=True),
        sa.Column("agent_id", sa.String(length=36), nullable=True),
        sa.Column("scan_id", sa.String(length=36), nullable=True),
        sa.Column("tool_id", sa.String(length=36), nullable=True),
        sa.Column("alert_type", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("source", sa.String(length=128), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["agent_id"], ["mcp_agents.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scan_jobs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["server_id"], ["mcp_servers.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tool_id"], ["mcp_tools.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_alerts_agent_id", "security_alerts", ["agent_id"], unique=False)
    op.create_index("ix_security_alerts_alert_type", "security_alerts", ["alert_type"], unique=False)
    op.create_index("ix_security_alerts_org_id", "security_alerts", ["org_id"], unique=False)
    op.create_index("ix_security_alerts_org_status", "security_alerts", ["org_id", "status"], unique=False)
    op.create_index("ix_security_alerts_server_id", "security_alerts", ["server_id"], unique=False)


def downgrade() -> None:
    op.drop_table("security_alerts")

    with op.batch_alter_table("mcp_tool_versions") as batch:
        batch.drop_column("annotations_json")
        batch.drop_column("output_schema_json")
        batch.drop_column("title")
        batch.drop_column("fingerprint_version")

    with op.batch_alter_table("mcp_tools") as batch:
        batch.drop_column("annotations_json")
        batch.drop_column("output_schema_json")
        batch.drop_column("fingerprint_version")
        batch.drop_column("title")

    with op.batch_alter_table("mcp_servers") as batch:
        batch.drop_constraint("uq_mcp_server_org_instance", type_="unique")
        batch.drop_index("ix_mcp_servers_logical_group")
        batch.drop_index("ix_mcp_servers_config_fingerprint")
        batch.drop_index("ix_mcp_servers_instance_key")
        batch.drop_column("logical_group")
        batch.drop_column("config_fingerprint")
        batch.drop_column("instance_key")
        batch.create_unique_constraint("uq_mcp_server_org_name_client", ["org_id", "name", "client"])

    with op.batch_alter_table("scan_jobs") as batch:
        batch.drop_index("ix_scan_jobs_inventory_server_id")
        batch.drop_column("inventory_server_id")
