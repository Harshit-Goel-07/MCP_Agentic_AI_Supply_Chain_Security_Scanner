"""Organization-scoped MCP server inventory, tool versioning, and assessment routes."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from mcpscan.analyzers.schema import infer_capabilities
from mcpscan.api.deps import AuthContext, _ensure_utc, get_db, record_audit_event, require_role
from mcpscan.api.routes_agents import require_agent_auth
from mcpscan.api.validation import PublicToolInput
from mcpscan.db.models import (
    FindingRecord,
    MCPAgent,
    MCPDiscoveryRun,
    MCPInventorySnapshot,
    MCPServer,
    MCPServerConnection,
    MCPTool,
    MCPToolVersion,
    OrgRole,
    ScanJob,
    SecurityAlert,
)
from mcpscan.graph import build_capability_graph, find_toxic_flows
from mcpscan.inventory_service import (
    ToolSubmissionItem,
    assess_inventory_server,
    enqueue_inventory_server_scan,
    ingest_server_inventory,
)
from mcpscan.models import Capability, ToolModel
from mcpscan.worker import RedisJobQueue

router = APIRouter(prefix="/api/v1/inventory", tags=["inventory"])


class RegisterServerRequest(BaseModel):
    """Register an MCP server in inventory (never accepts command, args, or env)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    client: str = Field(default="manual", min_length=1, max_length=64)
    transport: str = Field(default="unknown", pattern="^(stdio|sse|http|unknown)$")
    endpoint_url: str | None = Field(default=None, max_length=512)
    protocol_version: str | None = Field(default=None, max_length=32)
    tools: list[PublicToolInput] = Field(default_factory=list, max_length=500)
    trigger_scan: bool = False


class AgentToolInput(PublicToolInput):
    """Tool payload uploaded by MCPScan Agent (includes v2 metadata & fingerprint)."""

    title: str | None = Field(default=None, max_length=256)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)
    fingerprint_version: int = Field(default=2, ge=1, le=10)
    fingerprint: str | None = Field(default=None, max_length=64)


class AgentServerInventoryItem(BaseModel):
    """Sanitized server + tools payload uploaded by MCPScan Agent (forbids command/args/env)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    client: str = Field(default="custom", min_length=1, max_length=64)
    transport: str = Field(default="stdio", pattern="^(stdio|sse|http|unknown)$")
    endpoint_url: str | None = Field(default=None, max_length=512)
    protocol_version: str | None = Field(default=None, max_length=32)
    config_fingerprint: str | None = Field(default=None, max_length=64)
    lifecycle_state: str = Field(default="active", pattern="^(active|removed|unreadable)$")
    tools: list[AgentToolInput] = Field(default_factory=list, max_length=500)
    errors: list[str] = Field(default_factory=list, max_length=20)


class AgentInventorySubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_version: str = Field(default="0.1.0", max_length=32)
    trigger_scan: bool = False
    servers: list[AgentServerInventoryItem] = Field(default_factory=list, max_length=50)


def _server_view(srv: MCPServer) -> dict[str, Any]:
    return {
        "server_id": srv.id,
        "org_id": srv.org_id,
        "agent_id": srv.agent_id,
        "instance_key": srv.instance_key,
        "config_fingerprint": srv.config_fingerprint,
        "logical_group": srv.logical_group,
        "name": srv.name,
        "client": srv.client,
        "transport": srv.transport,
        "endpoint_url": srv.endpoint_url,
        "protocol_version": srv.protocol_version,
        "status": srv.status,
        "tool_count": srv.tool_count,
        "risk_score": srv.risk_score,
        "last_scan_id": srv.last_scan_id,
        "last_discovery_at": srv.last_discovery_at.isoformat() if srv.last_discovery_at else None,
        "created_at": srv.created_at.isoformat(),
        "updated_at": srv.updated_at.isoformat(),
    }


def _tool_view(tool: MCPTool, server_name: str | None = None) -> dict[str, Any]:
    return {
        "tool_id": tool.id,
        "server_id": tool.server_id,
        "server_name": server_name,
        "name": tool.name,
        "current_version": tool.current_version,
        "current_fingerprint": tool.current_fingerprint,
        "description": tool.description,
        "input_schema": json.loads(tool.input_schema_json or "{}"),
        "capabilities": json.loads(tool.capabilities_json or "[]"),
        "status": tool.status,
        "first_seen_at": tool.first_seen_at.isoformat(),
        "last_seen_at": tool.last_seen_at.isoformat(),
    }


@router.get("/summary")
def inventory_summary(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    now = datetime.now(UTC)
    servers = (
        db.execute(select(MCPServer).where(MCPServer.org_id == auth.org_id)).scalars().all()
    )
    agents = db.execute(select(MCPAgent).where(MCPAgent.org_id == auth.org_id)).scalars().all()
    total_tools = db.execute(
        select(func.count())
        .select_from(MCPTool)
        .where(MCPTool.org_id == auth.org_id, MCPTool.status == "active")
    ).scalar_one()

    connected_agents = 0
    disconnected_agents = 0
    for ag in agents:
        if ag.status == "revoked":
            continue
        if (
            ag.status == "connected"
            and ag.last_heartbeat_at is not None
            and (now - _ensure_utc(ag.last_heartbeat_at)) <= timedelta(minutes=5)
        ):
            connected_agents += 1
        else:
            disconnected_agents += 1

    awaiting = sum(1 for s in servers if s.status == "awaiting_assessment")
    scored = [s.risk_score for s in servers if s.risk_score is not None]
    last_disc_dates = [s.last_discovery_at for s in servers if s.last_discovery_at is not None]
    latest_disc = max(last_disc_dates).isoformat() if last_disc_dates else None

    latest_findings_rows = (
        db.execute(
            select(FindingRecord)
            .where(FindingRecord.org_id == auth.org_id)
            .order_by(FindingRecord.created_at.desc())
            .limit(8)
        )
        .scalars()
        .all()
    )

    return {
        "registered_servers": len(servers),
        "connected_agents": connected_agents,
        "disconnected_agents": disconnected_agents,
        "total_tools": total_tools,
        "servers_awaiting_assessment": awaiting,
        "last_discovery_at": latest_disc,
        "highest_risk_score": max(scored) if scored else None,
        "average_risk_score": round(sum(scored) / len(scored), 1) if scored else None,
        "latest_findings": [
            {
                "id": f.id,
                "scan_id": f.scan_id,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "server": f.server,
                "tool": f.tool,
                "title": f.title,
                "created_at": f.created_at.isoformat(),
            }
            for f in latest_findings_rows
        ],
    }


@router.post("/submit")
def agent_submit_inventory(
    payload: AgentInventorySubmitRequest,
    request: Request,
    agent: Annotated[MCPAgent, Depends(require_agent_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    now = datetime.now(UTC)
    agent.version = payload.agent_version
    agent.status = "connected"
    agent.last_heartbeat_at = now
    agent.discovered_server_count = len(payload.servers)

    queue: RedisJobQueue | None = getattr(request.app.state, "job_queue", None)
    notif_queue = getattr(request.app.state, "notification_queue", None)
    total_added = 0
    total_modified = 0
    total_removed = 0
    assessed_scan_ids: list[str] = []
    queued_job_ids: list[str] = []
    server_ids: list[str] = []

    for srv in payload.servers:
        items = [
            ToolSubmissionItem(
                name=t.name,
                title=t.title,
                description=t.description,
                input_schema=t.input_schema,
                output_schema=t.output_schema,
                annotations=t.annotations,
            )
            for t in srv.tools
        ]
        stats = ingest_server_inventory(
            db,
            org_id=agent.org_id,
            agent_id=agent.id,
            name=srv.name,
            client=srv.client,
            transport=srv.transport,
            endpoint_url=srv.endpoint_url,
            protocol_version=srv.protocol_version,
            tools=items,
            errors=srv.errors,
            source_attribution=f"agent:{agent.name}",
            config_fingerprint=srv.config_fingerprint,
            lifecycle_state=srv.lifecycle_state,
            notification_queue=notif_queue,
        )
        total_added += stats.added
        total_modified += stats.modified
        total_removed += stats.removed
        server_ids.append(stats.server.id)
        if payload.trigger_scan and items and srv.lifecycle_state == "active":
            if queue is not None:
                job = enqueue_inventory_server_scan(
                    db, queue, org_id=agent.org_id, server=stats.server
                )
                queued_job_ids.append(job.id)
                assessed_scan_ids.append(job.id)
            else:
                job, _ = assess_inventory_server(
                    db, org_id=agent.org_id, server=stats.server
                )
                assessed_scan_ids.append(job.id)

    record_audit_event(
        db,
        org_id=agent.org_id,
        action="inventory.agent_submitted",
        resource_type="mcp_agent",
        resource_id=agent.id,
        metadata={
            "servers": len(payload.servers),
            "added": total_added,
            "modified": total_modified,
            "removed": total_removed,
            "queued_jobs": len(queued_job_ids),
        },
    )
    return {
        "servers_processed": len(payload.servers),
        "server_ids": server_ids,
        "tools_added": total_added,
        "tools_modified": total_modified,
        "tools_removed": total_removed,
        "scan_ids": assessed_scan_ids,
        "job_ids": queued_job_ids,
    }


@router.post("/servers", status_code=status.HTTP_201_CREATED)
def register_server(
    payload: RegisterServerRequest,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    items = [
        ToolSubmissionItem(name=t.name, description=t.description, input_schema=t.input_schema)
        for t in payload.tools
    ]
    stats = ingest_server_inventory(
        db,
        org_id=auth.org_id,
        agent_id=None,
        name=payload.name,
        client=payload.client,
        transport=payload.transport,
        endpoint_url=payload.endpoint_url,
        protocol_version=payload.protocol_version,
        tools=items,
        source_attribution="manual_api",
    )
    scan_id: str | None = None
    if payload.trigger_scan and items:
        job, _ = assess_inventory_server(
            db,
            org_id=auth.org_id,
            server=stats.server,
            actor_user_id=auth.user_id,
            actor_api_key_id=auth.api_key_id,
        )
        scan_id = job.id

    record_audit_event(
        db,
        org_id=auth.org_id,
        action="inventory.server_registered",
        resource_type="mcp_server",
        resource_id=stats.server.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    view = _server_view(stats.server)
    view["scan_id"] = scan_id
    return view


@router.get("/servers")
def list_servers(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    q: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    stmt = select(MCPServer).where(MCPServer.org_id == auth.org_id)
    count_stmt = select(func.count()).select_from(MCPServer).where(MCPServer.org_id == auth.org_id)
    if status_filter:
        stmt = stmt.where(MCPServer.status == status_filter)
        count_stmt = count_stmt.where(MCPServer.status == status_filter)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(MCPServer.name.ilike(like))
        count_stmt = count_stmt.where(MCPServer.name.ilike(like))

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(stmt.order_by(MCPServer.updated_at.desc()).limit(limit).offset(offset))
        .scalars()
        .all()
    )
    return {"items": [_server_view(s) for s in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/servers/{server_id}")
def get_server_details(
    server_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    srv = db.execute(
        select(MCPServer).where(MCPServer.id == server_id, MCPServer.org_id == auth.org_id)
    ).scalar_one_or_none()
    if srv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Server not found.")

    tools = (
        db.execute(
            select(MCPTool)
            .where(MCPTool.org_id == auth.org_id, MCPTool.server_id == srv.id)
            .order_by(MCPTool.name.asc())
        )
        .scalars()
        .all()
    )
    conns = (
        db.execute(
            select(MCPServerConnection).where(
                MCPServerConnection.org_id == auth.org_id,
                MCPServerConnection.server_id == srv.id,
            )
        )
        .scalars()
        .all()
    )
    snapshots = (
        db.execute(
            select(MCPInventorySnapshot)
            .where(
                MCPInventorySnapshot.org_id == auth.org_id,
                MCPInventorySnapshot.server_id == srv.id,
            )
            .order_by(MCPInventorySnapshot.created_at.desc())
            .limit(10)
        )
        .scalars()
        .all()
    )
    return {
        "server": _server_view(srv),
        "tools": [_tool_view(t, srv.name) for t in tools],
        "connections": [
            {
                "id": c.id,
                "transport": c.transport,
                "endpoint_url": c.endpoint_url,
                "status": c.status,
                "last_error": c.last_error,
                "last_connected_at": c.last_connected_at.isoformat() if c.last_connected_at else None,
            }
            for c in conns
        ],
        "snapshots": [
            {
                "id": sn.id,
                "snapshot_hash": sn.snapshot_hash,
                "tool_count": sn.tool_count,
                "added_count": sn.added_count,
                "modified_count": sn.modified_count,
                "removed_count": sn.removed_count,
                "created_at": sn.created_at.isoformat(),
            }
            for sn in snapshots
        ],
    }


@router.post("/servers/{server_id}/scan")
def scan_inventory_server(
    server_id: str,
    request: Request,
    response: Response,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
    db: Annotated[Session, Depends(get_db)],
    enable_semantic: bool = False,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key", max_length=128)] = None,
) -> dict[str, Any]:
    srv = db.execute(
        select(MCPServer).where(MCPServer.id == server_id, MCPServer.org_id == auth.org_id)
    ).scalar_one_or_none()
    if srv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Server not found.")

    queue: RedisJobQueue | None = getattr(request.app.state, "job_queue", None)
    if queue is not None:
        job = enqueue_inventory_server_scan(
            db,
            queue,
            org_id=auth.org_id,
            server=srv,
            actor_user_id=auth.user_id,
            actor_api_key_id=auth.api_key_id,
            enable_semantic=enable_semantic,
            idempotency_key=idempotency_key,
        )
        response.status_code = status.HTTP_202_ACCEPTED
        return {
            "job_id": job.id,
            "scan_id": job.id,
            "server_id": srv.id,
            "status": job.status,
            "progress": job.progress,
        }

    job, result = assess_inventory_server(
        db,
        org_id=auth.org_id,
        server=srv,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
        enable_semantic=enable_semantic,
    )
    return {
        "job_id": job.id,
        "scan_id": job.id,
        "server_id": srv.id,
        "status": "succeeded",
        "risk_score": result.risk_score,
        "completeness": result.completeness,
        "findings_count": len(result.all_findings()),
    }


@router.get("/tools")
def list_inventory_tools(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    server_id: str | None = None,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    q: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    stmt = (
        select(MCPTool, MCPServer.name)
        .join(MCPServer, MCPTool.server_id == MCPServer.id)
        .where(MCPTool.org_id == auth.org_id)
    )
    count_stmt = select(func.count()).select_from(MCPTool).where(MCPTool.org_id == auth.org_id)
    if server_id:
        stmt = stmt.where(MCPTool.server_id == server_id)
        count_stmt = count_stmt.where(MCPTool.server_id == server_id)
    if status_filter:
        stmt = stmt.where(MCPTool.status == status_filter)
        count_stmt = count_stmt.where(MCPTool.status == status_filter)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(MCPTool.name.ilike(like))
        count_stmt = count_stmt.where(MCPTool.name.ilike(like))

    total = db.execute(count_stmt).scalar_one()
    rows = db.execute(stmt.order_by(MCPTool.last_seen_at.desc()).limit(limit).offset(offset)).all()
    return {
        "items": [_tool_view(tool, srv_name) for tool, srv_name in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/tools/{tool_id}/versions")
def get_tool_version_history(
    tool_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    tool = db.execute(
        select(MCPTool).where(MCPTool.id == tool_id, MCPTool.org_id == auth.org_id)
    ).scalar_one_or_none()
    if tool is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool not found.")
    srv = db.get(MCPServer, tool.server_id)
    versions = (
        db.execute(
            select(MCPToolVersion)
            .where(MCPToolVersion.org_id == auth.org_id, MCPToolVersion.tool_id == tool.id)
            .order_by(MCPToolVersion.version_number.desc())
        )
        .scalars()
        .all()
    )
    return {
        "tool": _tool_view(tool, srv.name if srv else None),
        "versions": [
            {
                "id": v.id,
                "version_number": v.version_number,
                "fingerprint": v.fingerprint,
                "change_type": v.change_type,
                "description": v.description,
                "input_schema": json.loads(v.input_schema_json or "{}"),
                "source_attribution": v.source_attribution,
                "created_at": v.created_at.isoformat(),
            }
            for v in versions
        ],
    }


@router.get("/discovery-runs")
def list_discovery_runs(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    total = db.execute(
        select(func.count()).select_from(MCPDiscoveryRun).where(MCPDiscoveryRun.org_id == auth.org_id)
    ).scalar_one()
    rows = db.execute(
        select(MCPDiscoveryRun, MCPServer.name)
        .outerjoin(MCPServer, MCPDiscoveryRun.server_id == MCPServer.id)
        .where(MCPDiscoveryRun.org_id == auth.org_id)
        .order_by(MCPDiscoveryRun.started_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return {
        "items": [
            {
                "id": run.id,
                "server_id": run.server_id,
                "server_name": srv_name,
                "agent_id": run.agent_id,
                "source": run.source,
                "status": run.status,
                "protocol_version": run.protocol_version,
                "tools_discovered": run.tools_discovered,
                "tools_added": run.tools_added,
                "tools_modified": run.tools_modified,
                "tools_removed": run.tools_removed,
                "errors": json.loads(run.errors_json or "[]"),
                "started_at": run.started_at.isoformat(),
                "finished_at": run.finished_at.isoformat(),
            }
            for run, srv_name in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/analytics")
def inventory_analytics(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    """Return real DB-backed KPIs, time-series charts, posture history, and activity timeline."""
    now = datetime.now(UTC)
    since_cutoff = now - timedelta(days=days)
    servers = (
        db.execute(select(MCPServer).where(MCPServer.org_id == auth.org_id)).scalars().all()
    )
    agents = db.execute(select(MCPAgent).where(MCPAgent.org_id == auth.org_id)).scalars().all()
    tools_count = db.execute(
        select(func.count())
        .select_from(MCPTool)
        .where(MCPTool.org_id == auth.org_id, MCPTool.status == "active")
    ).scalar_one()
    tool_changes = db.execute(
        select(func.count())
        .select_from(MCPToolVersion)
        .where(
            MCPToolVersion.org_id == auth.org_id,
            MCPToolVersion.change_type.in_(["modified", "removed"]),
            MCPToolVersion.created_at >= since_cutoff,
        )
    ).scalar_one()

    findings = (
        db.execute(
            select(FindingRecord)
            .where(FindingRecord.org_id == auth.org_id, FindingRecord.created_at >= since_cutoff)
            .order_by(FindingRecord.created_at.desc())
            .limit(500)
        )
        .scalars()
        .all()
    )
    runs = (
        db.execute(
            select(MCPDiscoveryRun)
            .where(MCPDiscoveryRun.org_id == auth.org_id, MCPDiscoveryRun.started_at >= since_cutoff)
            .order_by(MCPDiscoveryRun.started_at.desc())
            .limit(200)
        )
        .scalars()
        .all()
    )
    recent_versions = db.execute(
        select(MCPToolVersion, MCPTool.name)
        .join(MCPTool, MCPToolVersion.tool_id == MCPTool.id)
        .where(MCPToolVersion.org_id == auth.org_id)
        .order_by(MCPToolVersion.created_at.desc())
        .limit(15)
    ).all()
    recent_jobs = (
        db.execute(
            select(ScanJob)
            .where(ScanJob.org_id == auth.org_id)
            .order_by(ScanJob.created_at.desc())
            .limit(15)
        )
        .scalars()
        .all()
    )
    open_alerts = db.execute(
        select(func.count())
        .select_from(SecurityAlert)
        .where(SecurityAlert.org_id == auth.org_id, SecurityAlert.status == "open")
    ).scalar_one()

    connected_agents = 0
    disconnected_agents = 0
    for ag in agents:
        if ag.status == "revoked":
            continue
        if (
            ag.status == "connected"
            and ag.last_heartbeat_at is not None
            and (now - _ensure_utc(ag.last_heartbeat_at)) <= timedelta(minutes=5)
        ):
            connected_agents += 1
        else:
            disconnected_agents += 1

    scored = [s.risk_score for s in servers if s.risk_score is not None]
    avg_risk = round(sum(scored) / len(scored), 1) if scored else None
    posture = round(max(0.0, 100.0 - avg_risk), 1) if avg_risk is not None else None
    assessed = sum(1 for s in servers if s.status == "assessed")
    awaiting = sum(1 for s in servers if s.status == "awaiting_assessment")

    sev_dist: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    by_day: dict[str, dict[str, int]] = {}
    for f in findings:
        sev = f.severity.lower() if f.severity else "info"
        if sev not in sev_dist:
            sev = "info"
        sev_dist[sev] += 1
        day = _ensure_utc(f.created_at).strftime("%Y-%m-%d")
        bucket = by_day.setdefault(
            day, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}
        )
        bucket[sev] += 1
        bucket["total"] += 1

    findings_over_time = [{"date": d, **by_day[d]} for d in sorted(by_day.keys())]

    disc_by_day: dict[str, dict[str, int]] = {}
    for r in runs:
        day = _ensure_utc(r.started_at).strftime("%Y-%m-%d")
        b = disc_by_day.setdefault(day, {"runs": 0, "added": 0, "modified": 0, "removed": 0})
        b["runs"] += 1
        b["added"] += r.tools_added
        b["modified"] += r.tools_modified
        b["removed"] += r.tools_removed
    discovery_timeline = [{"date": d, **disc_by_day[d]} for d in sorted(disc_by_day.keys())]

    srv_map = {s.id: s.name for s in servers}
    activity: list[dict[str, Any]] = []
    for ag in agents[:10]:
        activity.append(
            {
                "id": f"agent-{ag.id}",
                "type": "agent_enrolled" if ag.status != "revoked" else "agent_revoked",
                "title": f"Agent '{ag.name}' ({ag.status})",
                "detail": f"{ag.platform} · v{ag.version}",
                "timestamp": _ensure_utc(ag.created_at).isoformat(),
                "resource_id": ag.id,
            }
        )
    for r in runs[:15]:
        activity.append(
            {
                "id": f"run-{r.id}",
                "type": "discovery_run",
                "title": f"Discovery on {srv_map.get(r.server_id or '', 'server')}",
                "detail": f"+{r.tools_added} added, ~{r.tools_modified} modified, -{r.tools_removed} removed",
                "timestamp": _ensure_utc(r.started_at).isoformat(),
                "resource_id": r.server_id,
            }
        )
    for ver, tool_name in recent_versions:
        activity.append(
            {
                "id": f"ver-{ver.id}",
                "type": f"tool_{ver.change_type}",
                "title": f"Tool '{tool_name}' {ver.change_type} (v{ver.version_number})",
                "detail": ver.source_attribution,
                "timestamp": _ensure_utc(ver.created_at).isoformat(),
                "resource_id": ver.tool_id,
            }
        )
    for job in recent_jobs:
        activity.append(
            {
                "id": f"job-{job.id}",
                "type": "security_scan",
                "title": f"Security scan {job.status}",
                "detail": f"Risk {job.risk_score}/100 · {job.completeness}",
                "timestamp": _ensure_utc(job.created_at).isoformat(),
                "resource_id": job.id,
            }
        )
    activity.sort(key=lambda item: item["timestamp"], reverse=True)

    return {
        "kpis": {
            "security_posture": posture,
            "highest_risk_score": max(scored) if scored else None,
            "registered_servers": len(servers),
            "assessed_servers": assessed,
            "awaiting_assessment": awaiting,
            "connected_agents": connected_agents,
            "disconnected_agents": disconnected_agents,
            "discovered_tools": tools_count,
            "open_critical_findings": sev_dist["critical"],
            "open_alerts": open_alerts,
            "tool_changes_detected": tool_changes,
        },
        "findings_over_time": findings_over_time,
        "posture_history": [
            {
                "date": _ensure_utc(job.created_at).strftime("%Y-%m-%d %H:%M"),
                "posture": max(0, 100 - int(job.risk_score)),
                "risk_score": int(job.risk_score),
            }
            for job in reversed(recent_jobs)
            if job.risk_score is not None
        ],
        "severity_distribution": sev_dist,
        "server_risk_distribution": [
            {
                "server_id": s.id,
                "name": s.name,
                "client": s.client,
                "risk_score": s.risk_score if s.risk_score is not None else 0,
                "assessed": s.risk_score is not None,
                "tool_count": s.tool_count,
                "status": s.status,
            }
            for s in servers
        ],
        "discovery_timeline": discovery_timeline,
        "recent_findings": [
            {
                "id": f.id,
                "scan_id": f.scan_id,
                "rule_id": f.rule_id,
                "owasp_mcp_id": f.owasp_mcp_id,
                "severity": f.severity,
                "confidence": f.confidence,
                "server": f.server,
                "tool": f.tool,
                "title": f.title,
                "created_at": _ensure_utc(f.created_at).isoformat(),
            }
            for f in findings[:12]
        ],
        "recent_activity": activity[:20],
    }


@router.get("/attack-paths")
def inventory_attack_paths(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Build real capability graph & potential toxic-flow paths across the org's MCP inventory."""
    servers = (
        db.execute(select(MCPServer).where(MCPServer.org_id == auth.org_id)).scalars().all()
    )
    active_tools = (
        db.execute(
            select(MCPTool).where(MCPTool.org_id == auth.org_id, MCPTool.status == "active")
        )
        .scalars()
        .all()
    )

    srv_by_id = {s.id: s for s in servers}
    tool_models: list[ToolModel] = []
    for row in active_tools:
        srv = srv_by_id.get(row.server_id)
        if srv is None:
            continue
        tm = ToolModel(
            server=srv.name,
            name=row.name,
            title=row.title,
            description=row.description,
            input_schema=json.loads(row.input_schema_json or "{}"),
            output_schema=json.loads(row.output_schema_json or "{}"),
            annotations=json.loads(row.annotations_json or "{}"),
        )
        stored_caps = json.loads(row.capabilities_json or "[]")
        if stored_caps:
            tm.capabilities = [Capability(c) for c in stored_caps if c in Capability._value2member_map_]
        else:
            tm.capabilities = infer_capabilities(tm)
        tool_models.append(tm)

    graph = build_capability_graph(tool_models)
    chains = find_toxic_flows(graph, tool_models)

    nodes: list[dict[str, Any]] = []
    for s in servers:
        nodes.append(
            {
                "id": f"srv:{s.name}",
                "kind": "server",
                "label": s.name,
                "client": s.client,
                "transport": s.transport,
                "risk_score": s.risk_score,
                "status": s.status,
            }
        )
    for tm in tool_models:
        caps = [c.value for c in tm.capabilities]
        role = "neutral"
        if Capability.READ_SENSITIVE in tm.capabilities or Capability.READ_UNTRUSTED in tm.capabilities:
            role = "source"
        if Capability.EGRESS in tm.capabilities:
            role = "sink" if role == "neutral" else "source_sink"
        nodes.append(
            {
                "id": f"tool:{tm.qualified_name}",
                "kind": "tool",
                "label": tm.name,
                "server": tm.server,
                "capabilities": caps,
                "role": role,
                "description": tm.description,
            }
        )

    edges: list[dict[str, Any]] = []
    for tm in tool_models:
        edges.append(
            {
                "id": f"own:{tm.server}->{tm.qualified_name}",
                "source": f"srv:{tm.server}",
                "target": f"tool:{tm.qualified_name}",
                "kind": "owns",
                "cross_server": False,
            }
        )
    for u, v, data in graph.edges(data=True):
        if u == v:
            continue
        edges.append(
            {
                "id": f"flow:{u}->{v}",
                "source": f"tool:{u}",
                "target": f"tool:{v}",
                "kind": "flow",
                "cross_server": bool(data.get("cross_server", False)),
            }
        )

    return {
        "nodes": nodes,
        "edges": edges,
        "chains": [
            {
                "id": f"chain-{idx}",
                "flow_type": c.flow_type,
                "severity": c.severity.value,
                "confidence": c.confidence,
                "path_status": c.path_status,
                "required_permissions": c.required_permissions,
                "assumptions": c.assumptions,
                "data_format_compatible": c.data_format_compatible,
                "path": [{"tool": st.tool, "capability": st.capability.value} for st in c.path],
            }
            for idx, c in enumerate(chains)
        ],
        "disclaimer": "Static capability graph inference identifies potential or reachable multi-tool paths; it does not prove a confirmed runtime exploit.",
    }
