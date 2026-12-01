"""Enterprise alert management, history, preferences, notification channels, and delivery routes."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from mcpscan.api.deps import (
    AuthContext,
    get_db,
    get_runtime_settings,
    record_audit_event,
    require_role,
)
from mcpscan.db.models import (
    AlertHistory,
    NotificationChannel,
    NotificationDelivery,
    OrganizationNotificationPreference,
    OrgRole,
    SecurityAlert,
)
from mcpscan.notifications import (
    RedisNotificationQueue,
    deliver_notification,
    encrypt_channel_secret,
    mask_url_or_secret,
)

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


class AlertActionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str = Field(default="", max_length=1000)
    suppressed_hours: int | None = Field(default=None, ge=1, le=2160)


class NotificationPreferencesUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    notifications_enabled: bool
    min_severity: str = Field(default="high", pattern="^(critical|high|medium|low|info)$")
    digest_mode: str = Field(default="immediate", pattern="^(immediate|hourly|daily)$")
    notify_on_events: list[str] = Field(default_factory=list, max_length=50)


class NotificationChannelCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    channel_type: str = Field(pattern="^(email|slack|webhook)$")
    enabled: bool = True
    min_severity: str = Field(default="high", pattern="^(critical|high|medium|low|info)$")
    event_types: list[str] = Field(default_factory=list, max_length=50)
    recipients: list[str] = Field(default_factory=list, max_length=25)
    slack_channel: str | None = Field(default=None, max_length=80)
    webhook_url: str | None = Field(default=None, max_length=512)
    signing_secret: str | None = Field(default=None, max_length=256)


class NotificationChannelUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    enabled: bool | None = None
    min_severity: str | None = Field(default=None, pattern="^(critical|high|medium|low|info)$")
    event_types: list[str] | None = Field(default=None, max_length=50)


def _alert_view(a: SecurityAlert) -> dict[str, Any]:
    return {
        "alert_id": a.id,
        "org_id": a.org_id,
        "server_id": a.server_id,
        "agent_id": a.agent_id,
        "scan_id": a.scan_id,
        "tool_id": a.tool_id,
        "alert_type": a.alert_type,
        "severity": a.severity,
        "status": a.status,
        "correlation_key": a.correlation_key,
        "occurrence_count": a.occurrence_count,
        "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else a.created_at.isoformat(),
        "title": a.title,
        "message": a.message,
        "evidence": json.loads(a.evidence_json or "{}"),
        "source": a.source,
        "actor_user_id": a.actor_user_id,
        "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
        "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None,
        "suppressed_at": a.suppressed_at.isoformat() if a.suppressed_at else None,
        "suppressed_until": a.suppressed_until.isoformat() if a.suppressed_until else None,
        "created_at": a.created_at.isoformat(),
    }


def _history_view(h: AlertHistory) -> dict[str, Any]:
    return {
        "history_id": h.id,
        "alert_id": h.alert_id,
        "action": h.action,
        "from_status": h.from_status,
        "to_status": h.to_status,
        "actor_user_id": h.actor_user_id,
        "actor_label": h.actor_label,
        "note": h.note,
        "metadata": json.loads(h.metadata_json or "{}"),
        "created_at": h.created_at.isoformat(),
    }


def _channel_view(c: NotificationChannel) -> dict[str, Any]:
    return {
        "channel_id": c.id,
        "org_id": c.org_id,
        "name": c.name,
        "channel_type": c.channel_type,
        "enabled": c.enabled,
        "min_severity": c.min_severity,
        "event_types": json.loads(c.event_types_json or "[]"),
        "config": json.loads(c.config_json or "{}"),
        "secret_preview": c.secret_preview,
        "created_at": c.created_at.isoformat(),
        "updated_at": c.updated_at.isoformat(),
    }


def _delivery_view(d: NotificationDelivery) -> dict[str, Any]:
    return {
        "delivery_id": d.id,
        "alert_id": d.alert_id,
        "channel_id": d.channel_id,
        "channel_type": d.channel_type,
        "status": d.status,
        "attempt_count": d.attempt_count,
        "max_attempts": d.max_attempts,
        "http_status": d.http_status,
        "error_message": d.error_message,
        "delivered_at": d.delivered_at.isoformat() if d.delivered_at else None,
        "created_at": d.created_at.isoformat(),
    }


@router.get("")
def list_alerts(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    severity: Annotated[str | None, Query()] = None,
    alert_type: Annotated[str | None, Query()] = None,
    search: Annotated[str | None, Query(max_length=120)] = None,
    since: Annotated[datetime | None, Query()] = None,
    until: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    stmt = select(SecurityAlert).where(SecurityAlert.org_id == auth.org_id)
    count_stmt = (
        select(func.count()).select_from(SecurityAlert).where(SecurityAlert.org_id == auth.org_id)
    )
    filters: list[Any] = []
    if status_filter:
        filters.append(SecurityAlert.status == status_filter)
    if severity:
        filters.append(SecurityAlert.severity == severity)
    if alert_type:
        filters.append(SecurityAlert.alert_type == alert_type)
    if search and search.strip():
        pat = f"%{search.strip()}%"
        filters.append(
            or_(
                SecurityAlert.title.ilike(pat),
                SecurityAlert.message.ilike(pat),
                SecurityAlert.source.ilike(pat),
                SecurityAlert.alert_type.ilike(pat),
            )
        )
    if since is not None:
        filters.append(SecurityAlert.created_at >= since)
    if until is not None:
        filters.append(SecurityAlert.created_at <= until)

    for cond in filters:
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(stmt.order_by(SecurityAlert.last_seen_at.desc(), SecurityAlert.created_at.desc()).limit(limit).offset(offset))
        .scalars()
        .all()
    )
    return {"items": [_alert_view(a) for a in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/preferences")
def get_notification_preferences(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    pref = db.get(OrganizationNotificationPreference, auth.org_id)
    if pref is None:
        return {
            "org_id": auth.org_id,
            "notifications_enabled": False,
            "min_severity": "high",
            "digest_mode": "immediate",
            "notify_on_events": [],
        }
    return {
        "org_id": pref.org_id,
        "notifications_enabled": pref.notifications_enabled,
        "min_severity": pref.min_severity,
        "digest_mode": pref.digest_mode,
        "notify_on_events": json.loads(pref.notify_on_events_json or "[]"),
        "updated_at": pref.updated_at.isoformat(),
    }


@router.put("/preferences")
def update_notification_preferences(
    payload: NotificationPreferencesUpdate,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    pref = db.get(OrganizationNotificationPreference, auth.org_id)
    if pref is None:
        pref = OrganizationNotificationPreference(org_id=auth.org_id)
        db.add(pref)
    pref.notifications_enabled = payload.notifications_enabled
    pref.min_severity = payload.min_severity
    pref.digest_mode = payload.digest_mode
    pref.notify_on_events_json = json.dumps(payload.notify_on_events)
    pref.updated_by_user_id = auth.user_id
    db.flush()
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="alerts.preferences_updated",
        resource_type="org_notification_preferences",
        resource_id=auth.org_id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
        metadata={"notifications_enabled": payload.notifications_enabled, "min_severity": payload.min_severity},
    )
    return {
        "org_id": pref.org_id,
        "notifications_enabled": pref.notifications_enabled,
        "min_severity": pref.min_severity,
        "digest_mode": pref.digest_mode,
        "notify_on_events": payload.notify_on_events,
    }


@router.get("/channels")
def list_notification_channels(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(NotificationChannel)
            .where(NotificationChannel.org_id == auth.org_id)
            .order_by(NotificationChannel.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {"items": [_channel_view(c) for c in rows]}


@router.post("/channels", status_code=status.HTTP_201_CREATED)
def create_notification_channel(
    payload: NotificationChannelCreate,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    settings = get_runtime_settings(request)
    config_obj: dict[str, Any] = {}
    secret_obj: dict[str, Any] = {}
    preview = ""

    if payload.channel_type == "email":
        recipients = [r.strip() for r in payload.recipients if r.strip()]
        if not recipients:
            raise HTTPException(status_code=422, detail="At least one recipient email is required.")
        config_obj = {"recipients": recipients}
        preview = recipients[0]
    elif payload.channel_type == "slack":
        if not payload.webhook_url:
            raise HTTPException(status_code=422, detail="webhook_url is required for Slack channel.")
        config_obj = {"channel": payload.slack_channel or ""}
        secret_obj = {"webhook_url": payload.webhook_url.strip()}
        preview = mask_url_or_secret(payload.webhook_url.strip())
    elif payload.channel_type == "webhook":
        if not payload.webhook_url or not payload.signing_secret:
            raise HTTPException(
                status_code=422,
                detail="webhook_url and signing_secret are required for signed webhooks.",
            )
        config_obj = {"url_preview": mask_url_or_secret(payload.webhook_url.strip())}
        secret_obj = {
            "webhook_url": payload.webhook_url.strip(),
            "signing_secret": payload.signing_secret,
        }
        preview = mask_url_or_secret(payload.webhook_url.strip())

    ciphertext = encrypt_channel_secret(json.dumps(secret_obj), settings)
    ch = NotificationChannel(
        org_id=auth.org_id,
        name=payload.name,
        channel_type=payload.channel_type,
        enabled=payload.enabled,
        min_severity=payload.min_severity,
        event_types_json=json.dumps(payload.event_types),
        config_json=json.dumps(config_obj),
        secret_ciphertext=ciphertext,
        secret_preview=preview[:32],
        created_by_user_id=auth.user_id,
    )
    db.add(ch)
    db.flush()
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="alerts.channel_created",
        resource_type="notification_channel",
        resource_id=ch.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
        metadata={"channel_type": ch.channel_type, "name": ch.name},
    )
    return _channel_view(ch)


@router.patch("/channels/{channel_id}")
def update_notification_channel(
    channel_id: str,
    payload: NotificationChannelUpdate,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ch = db.execute(
        select(NotificationChannel).where(
            NotificationChannel.id == channel_id,
            NotificationChannel.org_id == auth.org_id,
        )
    ).scalar_one_or_none()
    if ch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Channel not found.")
    if payload.name is not None:
        ch.name = payload.name
    if payload.enabled is not None:
        ch.enabled = payload.enabled
    if payload.min_severity is not None:
        ch.min_severity = payload.min_severity
    if payload.event_types is not None:
        ch.event_types_json = json.dumps(payload.event_types)
    db.flush()
    return _channel_view(ch)


@router.delete("/channels/{channel_id}")
def delete_notification_channel(
    channel_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    ch = db.execute(
        select(NotificationChannel).where(
            NotificationChannel.id == channel_id,
            NotificationChannel.org_id == auth.org_id,
        )
    ).scalar_one_or_none()
    if ch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Channel not found.")
    db.delete(ch)
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="alerts.channel_deleted",
        resource_type="notification_channel",
        resource_id=channel_id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return {"status": "deleted"}


@router.post("/channels/{channel_id}/test")
def test_notification_channel(
    channel_id: str,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ch = db.execute(
        select(NotificationChannel).where(
            NotificationChannel.id == channel_id,
            NotificationChannel.org_id == auth.org_id,
        )
    ).scalar_one_or_none()
    if ch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Channel not found.")

    delivery = NotificationDelivery(
        org_id=auth.org_id,
        alert_id=None,
        channel_id=ch.id,
        channel_type=ch.channel_type,
        status="queued",
        attempt_count=0,
        max_attempts=3,
    )
    db.add(delivery)
    db.flush()
    queue: RedisNotificationQueue | None = getattr(request.app.state, "notification_queue", None)
    if queue is not None:
        queue.enqueue(delivery.id)
        return _delivery_view(delivery)

    res = deliver_notification(
        db,
        delivery.id,
        settings=get_runtime_settings(request),
        email_sender=getattr(request.app.state, "email_sender", None),
        queue=None,
    )
    if res is None:
        raise HTTPException(status_code=500, detail="Notification delivery record missing after flush.")
    return _delivery_view(res)


@router.get("/deliveries")
def list_notification_deliveries(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(NotificationDelivery)
            .where(NotificationDelivery.org_id == auth.org_id)
            .order_by(NotificationDelivery.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return {"items": [_delivery_view(d) for d in rows]}


@router.get("/{alert_id}")
def get_alert_details(
    alert_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    alert = db.execute(
        select(SecurityAlert).where(SecurityAlert.id == alert_id, SecurityAlert.org_id == auth.org_id)
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    history = (
        db.execute(
            select(AlertHistory)
            .where(AlertHistory.alert_id == alert.id, AlertHistory.org_id == auth.org_id)
            .order_by(AlertHistory.created_at.asc())
        )
        .scalars()
        .all()
    )
    deliveries = (
        db.execute(
            select(NotificationDelivery)
            .where(NotificationDelivery.alert_id == alert.id, NotificationDelivery.org_id == auth.org_id)
            .order_by(NotificationDelivery.created_at.desc())
        )
        .scalars()
        .all()
    )
    out = _alert_view(alert)
    out["history"] = [_history_view(h) for h in history]
    out["deliveries"] = [_delivery_view(d) for d in deliveries]
    return out


def _transition_alert(
    db: Session,
    *,
    auth: AuthContext,
    alert_id: str,
    new_status: str,
    body: AlertActionBody | None = None,
) -> dict[str, Any]:
    alert = db.execute(
        select(SecurityAlert).where(SecurityAlert.id == alert_id, SecurityAlert.org_id == auth.org_id)
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    now = datetime.now(UTC)
    prev_status = alert.status
    alert.status = new_status
    alert.actor_user_id = auth.user_id
    if new_status == "acknowledged":
        alert.acknowledged_at = now
    elif new_status == "resolved":
        alert.resolved_at = now
    elif new_status == "suppressed":
        alert.suppressed_at = now
        if body and body.suppressed_hours:
            alert.suppressed_until = now + timedelta(hours=body.suppressed_hours)
    elif new_status == "open":
        alert.suppressed_until = None

    actor_label = auth.user_id or auth.api_key_id or "api_key"
    db.add(
        AlertHistory(
            org_id=auth.org_id,
            alert_id=alert.id,
            action=new_status if new_status != "open" else "reopened",
            from_status=prev_status,
            to_status=new_status,
            actor_user_id=auth.user_id,
            actor_label=actor_label[:160],
            note=(body.note if body else "") or f"Status changed from {prev_status} to {new_status}.",
        )
    )
    record_audit_event(
        db,
        org_id=auth.org_id,
        action=f"alert.{new_status}",
        resource_type="security_alert",
        resource_id=alert.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return _alert_view(alert)


@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
    db: Annotated[Session, Depends(get_db)],
    body: Annotated[AlertActionBody | None, Body()] = None,
) -> dict[str, Any]:
    return _transition_alert(db, auth=auth, alert_id=alert_id, new_status="acknowledged", body=body)


@router.post("/{alert_id}/resolve")
def resolve_alert(
    alert_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
    db: Annotated[Session, Depends(get_db)],
    body: Annotated[AlertActionBody | None, Body()] = None,
) -> dict[str, Any]:
    return _transition_alert(db, auth=auth, alert_id=alert_id, new_status="resolved", body=body)


@router.post("/{alert_id}/suppress")
def suppress_alert(
    alert_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
    db: Annotated[Session, Depends(get_db)],
    body: Annotated[AlertActionBody | None, Body()] = None,
) -> dict[str, Any]:
    return _transition_alert(db, auth=auth, alert_id=alert_id, new_status="suppressed", body=body)


@router.post("/{alert_id}/reopen")
def reopen_alert(
    alert_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
    db: Annotated[Session, Depends(get_db)],
    body: Annotated[AlertActionBody | None, Body()] = None,
) -> dict[str, Any]:
    return _transition_alert(db, auth=auth, alert_id=alert_id, new_status="open", body=body)
