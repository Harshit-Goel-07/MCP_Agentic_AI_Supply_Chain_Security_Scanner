"""Alert correlation, deduplication, history tracking, and security event emitters."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from mcpscan.db.models import AlertHistory, MCPAgent, SecurityAlert
from mcpscan.notifications import RedisNotificationQueue, enqueue_alert_notifications

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def compute_correlation_key(
    *,
    org_id: str,
    alert_type: str,
    server_id: str | None = None,
    agent_id: str | None = None,
    tool_id: str | None = None,
    rule_id: str | None = None,
) -> str:
    raw = f"{org_id}::{alert_type}::{server_id or ''}::{agent_id or ''}::{tool_id or ''}::{rule_id or ''}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def emit_or_correlate_alert(
    db: Session,
    *,
    org_id: str,
    alert_type: str,
    severity: str,
    title: str,
    message: str,
    source: str,
    server_id: str | None = None,
    agent_id: str | None = None,
    scan_id: str | None = None,
    tool_id: str | None = None,
    rule_id: str | None = None,
    evidence: dict[str, Any] | None = None,
    correlation_key: str | None = None,
    notification_queue: RedisNotificationQueue | None = None,
) -> SecurityAlert:
    """Create a new alert or correlate/deduplicate into an active/suppressed alert."""
    now = datetime.now(UTC)
    corr_key = correlation_key or compute_correlation_key(
        org_id=org_id,
        alert_type=alert_type,
        server_id=server_id,
        agent_id=agent_id,
        tool_id=tool_id,
        rule_id=rule_id,
    )
    existing = (
        db.execute(
            select(SecurityAlert)
            .where(
                SecurityAlert.org_id == org_id,
                SecurityAlert.correlation_key == corr_key,
                SecurityAlert.status.in_(["open", "acknowledged", "suppressed"]),
            )
            .order_by(SecurityAlert.created_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )

    if existing is not None:
        if existing.status == "suppressed" and existing.suppressed_until is not None and _ensure_utc(existing.suppressed_until) <= now:
            existing.status = "open"
        else:
            existing.occurrence_count += 1
            existing.last_seen_at = now
            if scan_id:
                existing.scan_id = scan_id
            escalated = _SEVERITY_RANK.get(severity.lower(), 0) > _SEVERITY_RANK.get(existing.severity.lower(), 0)
            if escalated:
                existing.severity = severity
                existing.title = title[:512]
            existing.message = message
            existing.evidence_json = json.dumps(evidence or {}, default=str)
            db.add(
                AlertHistory(
                    org_id=org_id,
                    alert_id=existing.id,
                    action="correlated",
                    from_status=existing.status,
                    to_status=existing.status,
                    actor_label=source[:160],
                    note=f"Correlated duplicate occurrence #{existing.occurrence_count}.",
                    metadata_json=json.dumps({"escalated": escalated, "severity": severity}),
                )
            )
            if escalated and existing.status != "suppressed":
                enqueue_alert_notifications(db, existing, queue=notification_queue)
            db.flush()
            return existing

    alert = SecurityAlert(
        org_id=org_id,
        server_id=server_id,
        agent_id=agent_id,
        scan_id=scan_id,
        tool_id=tool_id,
        alert_type=alert_type,
        severity=severity,
        status="open",
        correlation_key=corr_key,
        occurrence_count=1,
        last_seen_at=now,
        title=title[:512],
        message=message,
        evidence_json=json.dumps(evidence or {}, default=str),
        source=source[:128],
    )
    db.add(alert)
    db.flush()
    db.add(
        AlertHistory(
            org_id=org_id,
            alert_id=alert.id,
            action="created",
            from_status=None,
            to_status="open",
            actor_label=source[:160],
            note=f"Alert created ({alert_type}, severity={severity}).",
            metadata_json=json.dumps({"correlation_key": corr_key}),
        )
    )
    enqueue_alert_notifications(db, alert, queue=notification_queue)
    db.flush()
    return alert


def detect_disconnected_agents(
    db: Session,
    *,
    org_id: str | None = None,
    heartbeat_timeout_minutes: int = 5,
    notification_queue: RedisNotificationQueue | None = None,
) -> list[SecurityAlert]:
    """Detect agents whose heartbeat timed out, mark disconnected, and emit alerts."""
    cutoff = datetime.now(UTC) - timedelta(minutes=heartbeat_timeout_minutes)
    stmt = select(MCPAgent).where(MCPAgent.status == "connected", MCPAgent.revoked_at.is_(None))
    if org_id is not None:
        stmt = stmt.where(MCPAgent.org_id == org_id)
    agents = db.execute(stmt).scalars().all()
    emitted: list[SecurityAlert] = []
    for ag in agents:
        if ag.last_heartbeat_at is None:
            continue
        if _ensure_utc(ag.last_heartbeat_at) < cutoff:
            ag.status = "disconnected"
            alert = emit_or_correlate_alert(
                db,
                org_id=ag.org_id,
                agent_id=ag.id,
                alert_type="agent_disconnected",
                severity="high",
                title=f"MCPScan Agent '{ag.name}' disconnected",
                message=f"No heartbeat received for over {heartbeat_timeout_minutes} minutes.",
                source="agent_monitor",
                evidence={"agent_id": ag.id, "last_heartbeat_at": ag.last_heartbeat_at.isoformat()},
                notification_queue=notification_queue,
            )
            emitted.append(alert)
    return emitted
