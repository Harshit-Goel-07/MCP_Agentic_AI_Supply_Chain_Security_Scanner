"""Customer-operated MCP Security Gateway registration, policies, telemetry, and audit routes."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from mcpscan.alerting import emit_or_correlate_alert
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
from mcpscan.db.models import GatewayAuditEvent, GatewayPolicy, MCPGateway, OrgRole
from mcpscan.notifications import RedisNotificationQueue

router = APIRouter(prefix="/api/v1/gateways", tags=["gateways"])


class GatewayEnrollmentTokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(default="customer-gateway", min_length=2, max_length=160)
    environment: str = Field(default="production", pattern="^(local|staging|production)$")
    failure_mode: str = Field(default="fail_closed", pattern="^(fail_closed|fail_open)$")
    ttl_minutes: int = Field(default=15, ge=1, le=60)


class GatewayEnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enrollment_token: str = Field(min_length=16, max_length=256)
    name: str = Field(min_length=2, max_length=160)
    version: str = Field(default="0.1.0", max_length=32)


class GatewayHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(default="connected", pattern="^(connected|degraded)$")
    version: str = Field(default="0.1.0", max_length=32)
    upstream_count: int = Field(default=0, ge=0, le=500)
    failure_mode: str = Field(default="fail_closed", pattern="^(fail_closed|fail_open)$")


class GatewayPolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    gateway_id: str | None = None
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=10_000)
    action: str = Field(pattern="^(ALLOW|WARN|BLOCK)$")
    server_name: str | None = Field(default=None, max_length=256)
    tool_name: str | None = Field(default=None, max_length=256)
    min_risk_level: str | None = Field(default=None, pattern="^(critical|high|medium|low)$")
    capability: str | None = Field(
        default=None,
        pattern="^(EXECUTE|EGRESS|READ_SENSITIVE|READ_UNTRUSTED|WRITE_STATE)$",
    )
    approved_fingerprint: str | None = Field(default=None, max_length=64)
    is_exception: bool = False
    reason: str = Field(default="", max_length=512)


class GatewayPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    action: str | None = Field(default=None, pattern="^(ALLOW|WARN|BLOCK)$")
    priority: int | None = Field(default=None, ge=1, le=10_000)
    reason: str | None = Field(default=None, max_length=512)


class GatewayAuditItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=1, max_length=128)
    server_name: str = Field(min_length=1, max_length=256)
    tool_name: str | None = Field(default=None, max_length=256)
    method: str = Field(default="tools/call", max_length=64)
    decision: str = Field(pattern="^(ALLOW|WARN|BLOCK)$")
    reason: str = Field(default="", max_length=512)
    capability_summary: str = Field(default="", max_length=256)
    redacted_arg_keys: list[str] = Field(default_factory=list, max_length=50)
    latency_ms: float | None = Field(default=None, ge=0.0)
    event_timestamp: datetime | None = None


class GatewayAuditBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[GatewayAuditItem] = Field(min_length=1, max_length=200)


def require_gateway_auth(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    x_gateway_credential: Annotated[str | None, Header(alias="X-Gateway-Credential")] = None,
) -> MCPGateway:
    if not x_gateway_credential or not x_gateway_credential.strip():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing gateway credential.")
    cred_hash = hash_token(x_gateway_credential.strip())
    gw = db.execute(select(MCPGateway).where(MCPGateway.credential_hash == cred_hash)).scalar_one_or_none()
    if gw is None or gw.revoked_at is not None or gw.status == "revoked":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked gateway credential.")
    settings = get_runtime_settings(request)
    enforce_rate_limit(request, f"gateway:{gw.org_id}", limit=settings.rate_limit_api_per_minute)
    return gw


def _gateway_view(gw: MCPGateway) -> dict[str, Any]:
    now = datetime.now(UTC)
    effective_status = gw.status
    if (
        effective_status == "connected"
        and gw.last_heartbeat_at is not None
        and (now - _ensure_utc(gw.last_heartbeat_at)) > timedelta(minutes=5)
    ):
        effective_status = "disconnected"
    return {
        "gateway_id": gw.id,
        "org_id": gw.org_id,
        "name": gw.name,
        "environment": gw.environment,
        "version": gw.version,
        "status": effective_status,
        "failure_mode": gw.failure_mode,
        "credential_prefix": gw.credential_prefix,
        "upstream_count": gw.upstream_count,
        "last_heartbeat_at": gw.last_heartbeat_at.isoformat() if gw.last_heartbeat_at else None,
        "created_at": gw.created_at.isoformat(),
    }


def _policy_view(p: GatewayPolicy) -> dict[str, Any]:
    return {
        "policy_id": p.id,
        "org_id": p.org_id,
        "gateway_id": p.gateway_id,
        "name": p.name,
        "enabled": p.enabled,
        "priority": p.priority,
        "action": p.action,
        "server_name": p.server_name,
        "tool_name": p.tool_name,
        "min_risk_level": p.min_risk_level,
        "capability": p.capability,
        "approved_fingerprint": p.approved_fingerprint,
        "is_exception": p.is_exception,
        "reason": p.reason,
        "created_at": p.created_at.isoformat(),
    }


def _audit_view(a: GatewayAuditEvent) -> dict[str, Any]:
    return {
        "event_id": a.id,
        "gateway_id": a.gateway_id,
        "request_id": a.request_id,
        "server_name": a.server_name,
        "tool_name": a.tool_name,
        "method": a.method,
        "decision": a.decision,
        "reason": a.reason,
        "capability_summary": a.capability_summary,
        "redacted_args_summary": json.loads(a.redacted_args_summary or "{}"),
        "latency_ms": a.latency_ms,
        "event_timestamp": a.event_timestamp.isoformat(),
    }


def _require_gateway_enabled(request: Request) -> None:
    settings = get_runtime_settings(request)
    if not settings.enable_security_gateway:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MCP Security Gateway is disabled for general customers until release-gate sign-off.",
        )


@router.post("/enrollment-tokens", status_code=status.HTTP_201_CREATED)
def create_gateway_enrollment_token(
    payload: GatewayEnrollmentTokenCreate,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    _require_gateway_enabled(request)
    raw_token = f"mcpscan_gw_enroll_{generate_opaque_token()}"
    expires_at = datetime.now(UTC) + timedelta(minutes=payload.ttl_minutes)
    gw = MCPGateway(
        org_id=auth.org_id,
        created_by_user_id=auth.user_id,
        name=payload.name,
        environment=payload.environment,
        failure_mode=payload.failure_mode,
        status="pending",
        enrollment_token_hash=hash_token(raw_token),
        enrollment_expires_at=expires_at,
    )
    db.add(gw)
    db.flush()
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="gateway.enrollment_token_created",
        resource_type="mcp_gateway",
        resource_id=gw.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return {
        "gateway_id": gw.id,
        "enrollment_token": raw_token,
        "expires_at": expires_at.isoformat(),
    }


@router.post("/enroll")
def enroll_gateway(
    payload: GatewayEnrollRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    _require_gateway_enabled(request)
    tok_hash = hash_token(payload.enrollment_token.strip())
    gw = db.execute(select(MCPGateway).where(MCPGateway.enrollment_token_hash == tok_hash)).scalar_one_or_none()
    now = datetime.now(UTC)
    if (
        gw is None
        or gw.revoked_at is not None
        or gw.enrollment_expires_at is None
        or _ensure_utc(gw.enrollment_expires_at) <= now
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired enrollment token.")
    raw_cred = f"mcpscan_gw_{generate_opaque_token()}"
    gw.name = payload.name
    gw.version = payload.version
    gw.status = "connected"
    gw.enrollment_token_hash = None
    gw.enrollment_expires_at = None
    gw.credential_hash = hash_token(raw_cred)
    gw.credential_prefix = raw_cred[:16]
    gw.last_heartbeat_at = now
    return {"gateway_id": gw.id, "org_id": gw.org_id, "gateway_credential": raw_cred}


@router.post("/heartbeat")
def gateway_heartbeat(
    payload: GatewayHeartbeatRequest,
    gw: Annotated[MCPGateway, Depends(require_gateway_auth)],
) -> dict[str, Any]:
    gw.status = payload.status
    gw.version = payload.version
    gw.upstream_count = payload.upstream_count
    gw.failure_mode = payload.failure_mode
    gw.last_heartbeat_at = datetime.now(UTC)
    return {"gateway_id": gw.id, "status": gw.status}


@router.get("/sync-policies")
def sync_gateway_policies(
    gw: Annotated[MCPGateway, Depends(require_gateway_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(GatewayPolicy)
            .where(
                GatewayPolicy.org_id == gw.org_id,
                GatewayPolicy.enabled.is_(True),
                (GatewayPolicy.gateway_id.is_(None)) | (GatewayPolicy.gateway_id == gw.id),
            )
            .order_by(GatewayPolicy.priority.asc(), GatewayPolicy.created_at.asc())
        )
        .scalars()
        .all()
    )
    return {
        "gateway_id": gw.id,
        "failure_mode": gw.failure_mode,
        "policies": [_policy_view(p) for p in rows],
    }


@router.post("/audit")
def submit_gateway_audit(
    payload: GatewayAuditBatchRequest,
    request: Request,
    gw: Annotated[MCPGateway, Depends(require_gateway_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    notif_queue: RedisNotificationQueue | None = getattr(request.app.state, "notification_queue", None)
    now = datetime.now(UTC)
    blocked = 0
    warned = 0
    allowed = 0
    for item in payload.events:
        redacted_map = {str(k)[:64]: "[REDACTED]" for k in item.redacted_arg_keys}
        ev = GatewayAuditEvent(
            org_id=gw.org_id,
            gateway_id=gw.id,
            request_id=item.request_id,
            server_name=item.server_name,
            tool_name=item.tool_name,
            method=item.method,
            decision=item.decision,
            reason=item.reason,
            capability_summary=item.capability_summary,
            redacted_args_summary=json.dumps(redacted_map),
            latency_ms=item.latency_ms,
            event_timestamp=item.event_timestamp or now,
        )
        db.add(ev)
        if item.decision == "BLOCK":
            blocked += 1
            emit_or_correlate_alert(
                db,
                org_id=gw.org_id,
                alert_type="policy_violation",
                severity="high",
                title=f"Gateway blocked '{item.server_name}::{item.tool_name or item.method}'",
                message=item.reason or "Tool invocation blocked by MCPScan Security Gateway policy.",
                source=f"gateway:{gw.name}",
                evidence={"request_id": item.request_id, "gateway_id": gw.id, "decision": "BLOCK"},
                notification_queue=notif_queue,
            )
        elif item.decision == "WARN":
            warned += 1
        else:
            allowed += 1
    db.flush()
    return {"recorded": len(payload.events), "blocked": blocked, "warned": warned, "allowed": allowed}


@router.get("/policies")
def list_gateway_policies(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(GatewayPolicy)
            .where(GatewayPolicy.org_id == auth.org_id)
            .order_by(GatewayPolicy.priority.asc(), GatewayPolicy.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {"items": [_policy_view(p) for p in rows]}


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_gateway_policy(
    payload: GatewayPolicyCreate,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    _require_gateway_enabled(request)
    if payload.gateway_id is not None:
        gw = db.execute(
            select(MCPGateway).where(MCPGateway.id == payload.gateway_id, MCPGateway.org_id == auth.org_id)
        ).scalar_one_or_none()
        if gw is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Gateway not found.")
    policy = GatewayPolicy(
        org_id=auth.org_id,
        gateway_id=payload.gateway_id,
        name=payload.name,
        enabled=payload.enabled,
        priority=payload.priority,
        action=payload.action,
        server_name=payload.server_name,
        tool_name=payload.tool_name,
        min_risk_level=payload.min_risk_level,
        capability=payload.capability,
        approved_fingerprint=payload.approved_fingerprint,
        is_exception=payload.is_exception,
        reason=payload.reason,
        created_by_user_id=auth.user_id,
    )
    db.add(policy)
    db.flush()
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="gateway.policy_created",
        resource_type="gateway_policy",
        resource_id=policy.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return _policy_view(policy)


@router.patch("/policies/{policy_id}")
def update_gateway_policy(
    policy_id: str,
    payload: GatewayPolicyUpdate,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    policy = db.execute(
        select(GatewayPolicy).where(GatewayPolicy.id == policy_id, GatewayPolicy.org_id == auth.org_id)
    ).scalar_one_or_none()
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    if payload.enabled is not None:
        policy.enabled = payload.enabled
    if payload.action is not None:
        policy.action = payload.action
    if payload.priority is not None:
        policy.priority = payload.priority
    if payload.reason is not None:
        policy.reason = payload.reason
    db.flush()
    return _policy_view(policy)


@router.delete("/policies/{policy_id}")
def delete_gateway_policy(
    policy_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    policy = db.execute(
        select(GatewayPolicy).where(GatewayPolicy.id == policy_id, GatewayPolicy.org_id == auth.org_id)
    ).scalar_one_or_none()
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    db.delete(policy)
    return {"status": "deleted"}


@router.get("/audit")
def list_gateway_audit(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    decision: Annotated[str | None, Query()] = None,
    gateway_id: Annotated[str | None, Query()] = None,
    server_name: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> dict[str, Any]:
    stmt = select(GatewayAuditEvent).where(GatewayAuditEvent.org_id == auth.org_id)
    if decision:
        stmt = stmt.where(GatewayAuditEvent.decision == decision)
    if gateway_id:
        stmt = stmt.where(GatewayAuditEvent.gateway_id == gateway_id)
    if server_name:
        stmt = stmt.where(GatewayAuditEvent.server_name == server_name)
    rows = (
        db.execute(stmt.order_by(GatewayAuditEvent.event_timestamp.desc()).limit(limit))
        .scalars()
        .all()
    )
    counts = dict(
        db.execute(
            select(GatewayAuditEvent.decision, func.count())
            .where(GatewayAuditEvent.org_id == auth.org_id)
            .group_by(GatewayAuditEvent.decision)
        ).all()
    )
    return {
        "items": [_audit_view(r) for r in rows],
        "summary": {
            "ALLOW": int(counts.get("ALLOW", 0)),
            "WARN": int(counts.get("WARN", 0)),
            "BLOCK": int(counts.get("BLOCK", 0)),
        },
    }


@router.get("")
def list_gateways(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(MCPGateway).where(MCPGateway.org_id == auth.org_id).order_by(MCPGateway.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {"items": [_gateway_view(g) for g in rows]}


@router.post("/{gateway_id}/revoke")
def revoke_gateway(
    gateway_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    gw = db.execute(
        select(MCPGateway).where(MCPGateway.id == gateway_id, MCPGateway.org_id == auth.org_id)
    ).scalar_one_or_none()
    if gw is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Gateway not found.")
    gw.status = "revoked"
    gw.revoked_at = datetime.now(UTC)
    gw.credential_hash = None
    gw.enrollment_token_hash = None
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="gateway.revoked",
        resource_type="mcp_gateway",
        resource_id=gw.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return _gateway_view(gw)
