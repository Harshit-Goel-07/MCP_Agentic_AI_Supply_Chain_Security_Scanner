"""Customer agent enrollment, heartbeat, credential rotation, and revocation routes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from mcpscan.alerting import detect_disconnected_agents
from mcpscan.api.deps import (
    AuthContext,
    _ensure_utc,
    enforce_rate_limit,
    get_db,
    get_runtime_settings,
    record_audit_event,
    require_role,
)
from mcpscan.auth.security import generate_opaque_token, hash_token
from mcpscan.db.models import MCPAgent, OrgRole
from mcpscan.version import __version__

router = APIRouter(prefix="/api/v1/agents", tags=["agents"])


class EnrollmentTokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(default="customer-agent", min_length=2, max_length=160)
    ttl_minutes: int = Field(default=15, ge=1, le=60)


class AgentEnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enrollment_token: str = Field(min_length=16, max_length=256)
    name: str = Field(min_length=2, max_length=160)
    platform: str = Field(default="unknown", max_length=64)
    version: str = Field(default="0.1.0", max_length=32)


class AgentHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(default="connected", pattern="^(connected|degraded)$")
    version: str = Field(default="0.1.0", max_length=32)
    platform: str = Field(default="unknown", max_length=64)
    discovered_server_count: int = Field(default=0, ge=0, le=10_000)


def require_agent_auth(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    x_agent_credential: Annotated[str | None, Header(alias="X-Agent-Credential")] = None,
) -> MCPAgent:
    """Authenticate an enrolled, non-revoked customer agent via X-Agent-Credential."""
    if not x_agent_credential or not x_agent_credential.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing agent credential.",
        )
    cred_hash = hash_token(x_agent_credential.strip())
    agent = db.execute(
        select(MCPAgent).where(MCPAgent.credential_hash == cred_hash)
    ).scalar_one_or_none()
    if agent is None or agent.revoked_at is not None or agent.status == "revoked":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked agent credential.",
        )
    settings = get_runtime_settings(request)
    enforce_rate_limit(
        request,
        f"agent:{agent.org_id}",
        limit=settings.rate_limit_api_per_minute,
    )
    return agent


def _agent_view(agent: MCPAgent) -> dict[str, Any]:
    now = datetime.now(UTC)
    effective_status = agent.status
    if (
        effective_status == "connected"
        and agent.last_heartbeat_at is not None
        and (now - _ensure_utc(agent.last_heartbeat_at)) > timedelta(minutes=5)
    ):
        effective_status = "disconnected"
    return {
        "agent_id": agent.id,
        "org_id": agent.org_id,
        "name": agent.name,
        "platform": agent.platform,
        "version": agent.version,
        "status": effective_status,
        "credential_prefix": agent.credential_prefix,
        "discovered_server_count": agent.discovered_server_count,
        "last_heartbeat_at": agent.last_heartbeat_at.isoformat() if agent.last_heartbeat_at else None,
        "revoked_at": agent.revoked_at.isoformat() if agent.revoked_at else None,
        "created_at": agent.created_at.isoformat(),
    }


@router.post("/enrollment-tokens", status_code=status.HTTP_201_CREATED)
def create_enrollment_token(
    payload: EnrollmentTokenCreate,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    raw_token = f"mcpscan_enroll_{generate_opaque_token()}"
    now = datetime.now(UTC)
    expires_at = now + timedelta(minutes=payload.ttl_minutes)
    agent = MCPAgent(
        org_id=auth.org_id,
        created_by_user_id=auth.user_id,
        name=payload.name,
        status="pending",
        enrollment_token_hash=hash_token(raw_token),
        enrollment_expires_at=expires_at,
    )
    db.add(agent)
    db.flush()
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="agent.enrollment_token_created",
        resource_type="mcp_agent",
        resource_id=agent.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
        metadata={"ttl_minutes": payload.ttl_minutes},
    )
    return {
        "agent_id": agent.id,
        "enrollment_token": raw_token,
        "expires_at": expires_at.isoformat(),
    }


@router.post("/enroll")
def enroll_agent(
    payload: AgentEnrollRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    settings = get_runtime_settings(request)
    client_host = request.client.host if request.client else "unknown"
    enforce_rate_limit(request, f"agent_enroll:{client_host}", limit=settings.rate_limit_auth_per_minute)

    token_hash = hash_token(payload.enrollment_token.strip())
    agent = db.execute(
        select(MCPAgent).where(MCPAgent.enrollment_token_hash == token_hash)
    ).scalar_one_or_none()
    now = datetime.now(UTC)
    if (
        agent is None
        or agent.revoked_at is not None
        or agent.enrollment_expires_at is None
        or _ensure_utc(agent.enrollment_expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired enrollment token.",
        )

    raw_cred = f"mcpscan_agent_{generate_opaque_token()}"
    agent.name = payload.name
    agent.platform = payload.platform
    agent.version = payload.version
    agent.status = "connected"
    agent.enrollment_token_hash = None
    agent.enrollment_expires_at = None
    agent.credential_hash = hash_token(raw_cred)
    agent.credential_prefix = raw_cred[:18]
    agent.last_heartbeat_at = now

    record_audit_event(
        db,
        org_id=agent.org_id,
        action="agent.enrolled",
        resource_type="mcp_agent",
        resource_id=agent.id,
        metadata={"platform": payload.platform, "version": payload.version},
    )
    return {
        "agent_id": agent.id,
        "org_id": agent.org_id,
        "agent_credential": raw_cred,
        "latest_version": __version__,
    }


@router.post("/heartbeat")
def agent_heartbeat(
    payload: AgentHeartbeatRequest,
    agent: Annotated[MCPAgent, Depends(require_agent_auth)],
) -> dict[str, Any]:
    agent.status = payload.status
    agent.version = payload.version
    agent.platform = payload.platform
    agent.discovered_server_count = payload.discovered_server_count
    agent.last_heartbeat_at = datetime.now(UTC)
    return {
        "agent_id": agent.id,
        "status": agent.status,
        "latest_version": __version__,
    }


@router.post("/rotate-credential")
def rotate_agent_credential(
    agent: Annotated[MCPAgent, Depends(require_agent_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    raw_cred = f"mcpscan_agent_{generate_opaque_token()}"
    agent.credential_hash = hash_token(raw_cred)
    agent.credential_prefix = raw_cred[:18]
    record_audit_event(
        db,
        org_id=agent.org_id,
        action="agent.credential_rotated",
        resource_type="mcp_agent",
        resource_id=agent.id,
    )
    return {"agent_id": agent.id, "agent_credential": raw_cred}


@router.get("")
def list_agents(
    request: Request,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    detect_disconnected_agents(
        db,
        org_id=auth.org_id,
        notification_queue=getattr(request.app.state, "notification_queue", None),
    )
    rows = (
        db.execute(
            select(MCPAgent)
            .where(MCPAgent.org_id == auth.org_id)
            .order_by(MCPAgent.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {"items": [_agent_view(a) for a in rows]}


@router.post("/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    agent = db.execute(
        select(MCPAgent).where(MCPAgent.id == agent_id, MCPAgent.org_id == auth.org_id)
    ).scalar_one_or_none()
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    agent.status = "revoked"
    agent.revoked_at = datetime.now(UTC)
    agent.credential_hash = None
    agent.enrollment_token_hash = None
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="agent.revoked",
        resource_type="mcp_agent",
        resource_id=agent.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return _agent_view(agent)
