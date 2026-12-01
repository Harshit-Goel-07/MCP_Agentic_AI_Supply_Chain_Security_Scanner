"""Add Phase 09 agent and versioned MCP inventory tables.

Revision ID: 0004_inventory_and_agents
Revises: 0003_suppressions
Create Date: 2026-11-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_inventory_and_agents"
down_revision: str | Sequence[str] | None = "0003_suppressions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "mcp_agents",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("platform", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("enrollment_token_hash", sa.String(length=64), nullable=True),
        sa.Column("enrollment_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("credential_hash", sa.String(length=64), nullable=True),
        sa.Column("credential_prefix", sa.String(length=16), nullable=True),
        sa.Column("discovered_server_count", sa.Integer(), nullable=False),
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
    op.create_index("ix_mcp_agents_credential_hash", "mcp_agents", ["credential_hash"], unique=True)
    op.create_index(
        "ix_mcp_agents_enrollment_token_hash",
        "mcp_agents",
        ["enrollment_token_hash"],
        unique=True,
    )
    op.create_index("ix_mcp_agents_org_id", "mcp_agents", ["org_id"], unique=False)
    op.create_index("ix_mcp_agents_org_status", "mcp_agents", ["org_id", "status"], unique=False)

    op.create_table(
        "mcp_servers",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("client", sa.String(length=64), nullable=False),
        sa.Column("transport", sa.String(length=32), nullable=False),
        sa.Column("endpoint_url", sa.String(length=512), nullable=True),
        sa.Column("protocol_version", sa.String(length=32), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("tool_count", sa.Integer(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("last_scan_id", sa.String(length=36), nullable=True),
        sa.Column("last_discovery_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["mcp_agents.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["last_scan_id"], ["scan_jobs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("org_id", "name", "client", name="uq_mcp_server_org_name_client"),
    )
    op.create_index("ix_mcp_servers_agent_id", "mcp_servers", ["agent_id"], unique=False)
    op.create_index("ix_mcp_servers_org_id", "mcp_servers", ["org_id"], unique=False)
    op.create_index("ix_mcp_servers_org_status", "mcp_servers", ["org_id", "status"], unique=False)

    op.create_table(
        "mcp_server_connections",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("server_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=36), nullable=True),
        sa.Column("transport", sa.String(length=32), nullable=False),
        sa.Column("endpoint_url", sa.String(length=512), nullable=True),
        sa.Column("auth_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_connected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["mcp_agents.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["server_id"], ["mcp_servers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_mcp_conn_org_server", "mcp_server_connections", ["org_id", "server_id"], unique=False
    )
    op.create_index(
        "ix_mcp_server_connections_org_id", "mcp_server_connections", ["org_id"], unique=False
    )
    op.create_index(
        "ix_mcp_server_connections_server_id",
        "mcp_server_connections",
        ["server_id"],
        unique=False,
    )

    op.create_table(
        "mcp_tools",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("server_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("current_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("input_schema_json", sa.Text(), nullable=False),
        sa.Column("capabilities_json", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["server_id"], ["mcp_servers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("server_id", "name", name="uq_mcp_tool_server_name"),
    )
    op.create_index(
        "ix_mcp_tools_current_fingerprint", "mcp_tools", ["current_fingerprint"], unique=False
    )
    op.create_index("ix_mcp_tools_org_id", "mcp_tools", ["org_id"], unique=False)
    op.create_index("ix_mcp_tools_org_server", "mcp_tools", ["org_id", "server_id"], unique=False)
    op.create_index("ix_mcp_tools_server_id", "mcp_tools", ["server_id"], unique=False)

    op.create_table(
        "mcp_tool_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("tool_id", sa.String(length=36), nullable=False),
        sa.Column("server_id", sa.String(length=36), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("change_type", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("input_schema_json", sa.Text(), nullable=False),
        sa.Column("source_attribution", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["server_id"], ["mcp_servers.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tool_id"], ["mcp_tools.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_mcp_tool_versions_fingerprint", "mcp_tool_versions", ["fingerprint"], unique=False
    )
    op.create_index("ix_mcp_tool_versions_org_id", "mcp_tool_versions", ["org_id"], unique=False)
    op.create_index(
        "ix_mcp_tool_versions_org_tool", "mcp_tool_versions", ["org_id", "tool_id"], unique=False
    )
    op.create_index(
        "ix_mcp_tool_versions_server_id", "mcp_tool_versions", ["server_id"], unique=False
    )
    op.create_index("ix_mcp_tool_versions_tool_id", "mcp_tool_versions", ["tool_id"], unique=False)

    op.create_table(
        "mcp_inventory_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("server_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=36), nullable=True),
        sa.Column("snapshot_hash", sa.String(length=64), nullable=False),
        sa.Column("tool_count", sa.Integer(), nullable=False),
        sa.Column("added_count", sa.Integer(), nullable=False),
        sa.Column("modified_count", sa.Integer(), nullable=False),
        sa.Column("removed_count", sa.Integer(), nullable=False),
        sa.Column("summary_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["mcp_agents.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["server_id"], ["mcp_servers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_mcp_inventory_snapshots_org_id", "mcp_inventory_snapshots", ["org_id"], unique=False
    )
    op.create_index(
        "ix_mcp_inventory_snapshots_server_id",
        "mcp_inventory_snapshots",
        ["server_id"],
        unique=False,
    )
    op.create_index(
        "ix_mcp_inventory_snapshots_snapshot_hash",
        "mcp_inventory_snapshots",
        ["snapshot_hash"],
        unique=False,
    )
    op.create_index(
        "ix_mcp_snapshots_org_server",
        "mcp_inventory_snapshots",
        ["org_id", "server_id"],
        unique=False,
    )

    op.create_table(
        "mcp_discovery_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("server_id", sa.String(length=36), nullable=True),
        sa.Column("agent_id", sa.String(length=36), nullable=True),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("protocol_version", sa.String(length=32), nullable=True),
        sa.Column("tools_discovered", sa.Integer(), nullable=False),
        sa.Column("tools_added", sa.Integer(), nullable=False),
        sa.Column("tools_modified", sa.Integer(), nullable=False),
        sa.Column("tools_removed", sa.Integer(), nullable=False),
        sa.Column("errors_json", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["mcp_agents.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["server_id"], ["mcp_servers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_mcp_discovery_runs_agent_id", "mcp_discovery_runs", ["agent_id"], unique=False)
    op.create_index("ix_mcp_discovery_runs_org_id", "mcp_discovery_runs", ["org_id"], unique=False)
    op.create_index(
        "ix_mcp_discovery_runs_org_started",
        "mcp_discovery_runs",
        ["org_id", "started_at"],
        unique=False,
    )
    op.create_index("ix_mcp_discovery_runs_server_id", "mcp_discovery_runs", ["server_id"], unique=False)


def downgrade() -> None:
    op.drop_table("mcp_discovery_runs")
    op.drop_table("mcp_inventory_snapshots")
    op.drop_table("mcp_tool_versions")
    op.drop_table("mcp_tools")
    op.drop_table("mcp_server_connections")
    op.drop_table("mcp_servers")
    op.drop_table("mcp_agents")
