"""Versioned MCP inventory ingestion, v2 fingerprinting, alerts, and background scan dispatch."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcpscan.notifications import RedisNotificationQueue

from sqlalchemy import select
from sqlalchemy.orm import Session

from mcpscan.alerting import emit_or_correlate_alert
from mcpscan.api.deps import record_audit_event
from mcpscan.config import Settings
from mcpscan.connector.url_guard import redact_auth_headers
from mcpscan.db.models import (
    FindingRecord,
    MCPDiscoveryRun,
    MCPInventorySnapshot,
    MCPServer,
    MCPServerConnection,
    MCPTool,
    MCPToolVersion,
    ReportRecord,
    ScanJob,
    ToolManifest,
)
from mcpscan.models import ScanResult, ServerModel, ToolModel, Transport
from mcpscan.report import to_sarif
from mcpscan.scanner import Scanner
from mcpscan.version import __version__
from mcpscan.worker import RedisJobQueue

FINGERPRINT_VERSION = 2


def compute_server_instance_key(
    *,
    agent_id: str | None,
    client: str,
    name: str,
    config_fingerprint: str | None = None,
) -> str:
    """Compute unique per-agent / per-config server instance identity key."""
    raw = f"{agent_id or 'manual'}::{client}::{name}::{config_fingerprint or ''}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def canonical_tool_fingerprint_v2(
    *,
    name: str,
    title: str | None = None,
    description: str = "",
    input_schema: dict[str, Any] | None = None,
    output_schema: dict[str, Any] | None = None,
    annotations: dict[str, Any] | None = None,
) -> str:
    """Compute canonical v2 SHA-256 fingerprint matching ``ToolModel.fingerprint_v2``."""
    ann = annotations or {}
    normalized_annotations = {
        "readOnlyHint": ann.get("readOnlyHint"),
        "destructiveHint": ann.get("destructiveHint"),
        "idempotentHint": ann.get("idempotentHint"),
        "openWorldHint": ann.get("openWorldHint"),
        **{
            k: v
            for k, v in sorted(ann.items())
            if k not in {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
        },
    }
    payload = json.dumps(
        {
            "v": FINGERPRINT_VERSION,
            "name": name.strip(),
            "title": (title or "").strip(),
            "description": " ".join(description.split()),
            "input_schema": input_schema or {},
            "output_schema": output_schema or {},
            "annotations": normalized_annotations,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def strip_url_secrets(url: str | None) -> str | None:
    """Strip any userinfo or query parameters from stored endpoint URLs."""
    if not url:
        return None
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(url.strip())
    if not parts.scheme or not parts.hostname:
        return None
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", "", ""))


@dataclass(frozen=True)
class ToolSubmissionItem:
    name: str
    description: str
    input_schema: dict[str, Any]
    title: str | None = None
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None


@dataclass(frozen=True)
class IngestionStats:
    server: MCPServer
    added: int
    modified: int
    removed: int
    total_active: int
    discovery_run_id: str


def _emit_alert(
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
    notification_queue: RedisNotificationQueue | None = None,
) -> None:
    emit_or_correlate_alert(
        db,
        org_id=org_id,
        alert_type=alert_type,
        severity=severity,
        title=title,
        message=message,
        source=source,
        server_id=server_id,
        agent_id=agent_id,
        scan_id=scan_id,
        tool_id=tool_id,
        rule_id=rule_id,
        evidence=evidence,
        notification_queue=notification_queue,
    )


def _is_suspicious_new_tool(item: ToolSubmissionItem) -> bool:
    ann = item.annotations or {}
    if ann.get("destructiveHint") is True:
        return True
    lower = f"{item.name} {item.description}".lower()
    return any(tok in lower for tok in ("ignore previous", "exfiltrat", ".ssh", "id_rsa", "password"))


def ingest_server_inventory(
    db: Session,
    *,
    org_id: str,
    agent_id: str | None,
    name: str,
    client: str,
    transport: str,
    endpoint_url: str | None,
    protocol_version: str | None,
    tools: list[ToolSubmissionItem],
    errors: list[str] | None = None,
    source_attribution: str = "agent",
    auth_type: str = "none",
    config_fingerprint: str | None = None,
    lifecycle_state: str = "active",
    notification_queue: RedisNotificationQueue | None = None,
) -> IngestionStats:
    """Upsert agent-scoped server instance, track v2 tool versions, and emit alerts."""
    now = datetime.now(UTC)
    clean_url = strip_url_secrets(endpoint_url)
    clean_errors = [str(redact_auth_headers({"err": e})["err"]) for e in (errors or [])]
    instance_key = compute_server_instance_key(
        agent_id=agent_id,
        client=client,
        name=name,
        config_fingerprint=config_fingerprint,
    )

    srv = db.execute(
        select(MCPServer).where(
            MCPServer.org_id == org_id,
            MCPServer.instance_key == instance_key,
        )
    ).scalar_one_or_none()

    if srv is None:
        srv = MCPServer(
            org_id=org_id,
            agent_id=agent_id,
            instance_key=instance_key,
            config_fingerprint=config_fingerprint,
            logical_group=name,
            name=name,
            client=client,
            transport=transport,
            endpoint_url=clean_url,
            protocol_version=protocol_version,
            status="awaiting_assessment",
            last_discovery_at=now,
        )
        db.add(srv)
        db.flush()
    else:
        if agent_id is not None:
            srv.agent_id = agent_id
        if config_fingerprint is not None:
            srv.config_fingerprint = config_fingerprint
        srv.logical_group = name
        srv.transport = transport
        if clean_url is not None:
            srv.endpoint_url = clean_url
        if protocol_version is not None:
            srv.protocol_version = protocol_version
        if lifecycle_state == "active" and srv.status in {"removed", "stale"}:
            srv.status = "assessed" if srv.last_scan_id else "awaiting_assessment"
        srv.last_discovery_at = now

    conn = db.execute(
        select(MCPServerConnection).where(
            MCPServerConnection.org_id == org_id,
            MCPServerConnection.server_id == srv.id,
        )
    ).scalar_one_or_none()
    conn_status = (
        "removed"
        if lifecycle_state == "removed"
        else ("error" if (clean_errors or lifecycle_state == "unreadable") else "active")
    )
    if conn is None:
        conn = MCPServerConnection(
            org_id=org_id,
            server_id=srv.id,
            agent_id=agent_id,
            transport=transport,
            endpoint_url=clean_url,
            auth_type=auth_type,
            status=conn_status,
            last_error="; ".join(clean_errors)[:1000] if clean_errors else None,
            last_connected_at=now,
        )
        db.add(conn)
    else:
        conn.transport = transport
        conn.endpoint_url = clean_url
        conn.status = conn_status
        conn.last_error = "; ".join(clean_errors)[:1000] if clean_errors else None
        conn.last_connected_at = now

    if lifecycle_state == "removed":
        _emit_alert(
            db,
            org_id=org_id,
            server_id=srv.id,
            agent_id=agent_id,
            alert_type="server_removed",
            severity="low",
            title=f"MCP server '{name}' removed from agent configuration",
            message="; ".join(clean_errors)[:1000] or "Server configuration disappeared on agent.",
            source=source_attribution,
            evidence={"lifecycle_state": "removed", "errors": clean_errors},
            notification_queue=notification_queue,
        )
    elif clean_errors:
        prior_fail = (
            db.execute(
                select(MCPDiscoveryRun)
                .where(
                    MCPDiscoveryRun.org_id == org_id,
                    MCPDiscoveryRun.server_id == srv.id,
                    MCPDiscoveryRun.status.in_(["partial", "failed"]),
                )
                .limit(1)
            )
            .scalars()
            .first()
        )
        _emit_alert(
            db,
            org_id=org_id,
            server_id=srv.id,
            agent_id=agent_id,
            alert_type="discovery_failure",
            severity="high" if prior_fail is not None else "medium",
            title=(
                f"Repeated discovery failures on MCP server '{name}'"
                if prior_fail is not None
                else f"Discovery failure on MCP server '{name}'"
            ),
            message="; ".join(clean_errors)[:1000],
            source=source_attribution,
            evidence={"errors": clean_errors, "repeated": prior_fail is not None},
            notification_queue=notification_queue,
        )

    existing_tools = {
        t.name: t
        for t in db.execute(
            select(MCPTool).where(MCPTool.org_id == org_id, MCPTool.server_id == srv.id)
        )
        .scalars()
        .all()
    }

    incoming_by_name = {t.name: t for t in tools}
    added = 0
    modified = 0
    removed = 0

    for tool_name, item in incoming_by_name.items():
        fp = canonical_tool_fingerprint_v2(
            name=item.name,
            title=item.title,
            description=item.description,
            input_schema=item.input_schema,
            output_schema=item.output_schema,
            annotations=item.annotations,
        )
        schema_json = json.dumps(item.input_schema, sort_keys=True)
        out_schema_json = json.dumps(item.output_schema or {}, sort_keys=True)
        ann_json = json.dumps(item.annotations or {}, sort_keys=True)
        existing = existing_tools.get(tool_name)
        if existing is None:
            tool_row = MCPTool(
                org_id=org_id,
                server_id=srv.id,
                name=tool_name,
                title=item.title,
                current_version=1,
                fingerprint_version=FINGERPRINT_VERSION,
                current_fingerprint=fp,
                description=item.description,
                input_schema_json=schema_json,
                output_schema_json=out_schema_json,
                annotations_json=ann_json,
                status="active",
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(tool_row)
            db.flush()
            db.add(
                MCPToolVersion(
                    org_id=org_id,
                    tool_id=tool_row.id,
                    server_id=srv.id,
                    version_number=1,
                    fingerprint_version=FINGERPRINT_VERSION,
                    fingerprint=fp,
                    change_type="added",
                    title=item.title,
                    description=item.description,
                    input_schema_json=schema_json,
                    output_schema_json=out_schema_json,
                    annotations_json=ann_json,
                    source_attribution=source_attribution,
                )
            )
            if _is_suspicious_new_tool(item):
                _emit_alert(
                    db,
                    org_id=org_id,
                    server_id=srv.id,
                    agent_id=agent_id,
                    tool_id=tool_row.id,
                    alert_type="suspicious_new_tool",
                    severity="high",
                    title=f"Suspicious new tool '{tool_name}' discovered on '{name}'",
                    message="Newly discovered tool carries destructive annotations or suspicious instructions.",
                    source=source_attribution,
                    evidence={"fingerprint": fp},
                    notification_queue=notification_queue,
                )
            added += 1
        else:
            existing.last_seen_at = now
            if existing.current_fingerprint != fp or existing.status == "removed":
                next_ver = existing.current_version + 1
                existing.current_version = next_ver
                existing.fingerprint_version = FINGERPRINT_VERSION
                existing.current_fingerprint = fp
                existing.title = item.title
                existing.description = item.description
                existing.input_schema_json = schema_json
                existing.output_schema_json = out_schema_json
                existing.annotations_json = ann_json
                existing.status = "active"
                db.add(
                    MCPToolVersion(
                        org_id=org_id,
                        tool_id=existing.id,
                        server_id=srv.id,
                        version_number=next_ver,
                        fingerprint_version=FINGERPRINT_VERSION,
                        fingerprint=fp,
                        change_type="modified",
                        title=item.title,
                        description=item.description,
                        input_schema_json=schema_json,
                        output_schema_json=out_schema_json,
                        annotations_json=ann_json,
                        source_attribution=source_attribution,
                    )
                )
                _emit_alert(
                    db,
                    org_id=org_id,
                    server_id=srv.id,
                    agent_id=agent_id,
                    tool_id=existing.id,
                    alert_type="tool_modified",
                    severity="high" if _is_suspicious_new_tool(item) else "medium",
                    title=f"Tool '{tool_name}' modified (v{next_ver}) on '{name}'",
                    message="Tool metadata, schema, or annotations changed since last discovery.",
                    source=source_attribution,
                    evidence={"version": next_ver, "fingerprint": fp},
                    notification_queue=notification_queue,
                )
                modified += 1

    if lifecycle_state == "removed" or (lifecycle_state == "active" and not clean_errors):
        for tool_name, existing in existing_tools.items():
            if (lifecycle_state == "removed" or tool_name not in incoming_by_name) and existing.status == "active":
                next_ver = existing.current_version + 1
                existing.current_version = next_ver
                existing.status = "removed"
                existing.last_seen_at = now
                db.add(
                    MCPToolVersion(
                        org_id=org_id,
                        tool_id=existing.id,
                        server_id=srv.id,
                        version_number=next_ver,
                        fingerprint_version=existing.fingerprint_version,
                        fingerprint=existing.current_fingerprint,
                        change_type="removed",
                        title=existing.title,
                        description=existing.description,
                        input_schema_json=existing.input_schema_json,
                        output_schema_json=existing.output_schema_json,
                        annotations_json=existing.annotations_json,
                        source_attribution=source_attribution,
                    )
                )
                if lifecycle_state == "active":
                    _emit_alert(
                        db,
                        org_id=org_id,
                        server_id=srv.id,
                        agent_id=agent_id,
                        tool_id=existing.id,
                        alert_type="tool_removed",
                        severity="medium",
                        title=f"Tool '{tool_name}' removed from '{name}'",
                        message="Previously discovered MCP tool is no longer advertised by the server.",
                        source=source_attribution,
                        evidence={"tool": tool_name, "version": next_ver},
                        notification_queue=notification_queue,
                    )
                removed += 1

    if lifecycle_state == "removed":
        active_count = 0
        srv.tool_count = 0
        srv.status = "removed"
    elif lifecycle_state == "unreadable":
        active_count = sum(1 for t in existing_tools.values() if t.status == "active")
        srv.tool_count = active_count
        srv.status = "stale"
    else:
        active_count = len(incoming_by_name)
        srv.tool_count = active_count
        if added > 0 or modified > 0 or removed > 0:
            srv.status = "awaiting_assessment"

    snap_payload = sorted(
        (
            t.name,
            canonical_tool_fingerprint_v2(
                name=t.name,
                title=t.title,
                description=t.description,
                input_schema=t.input_schema,
                output_schema=t.output_schema,
                annotations=t.annotations,
            ),
        )
        for t in incoming_by_name.values()
    )
    snap_hash = hashlib.sha256(json.dumps(snap_payload).encode("utf-8")).hexdigest()
    db.add(
        MCPInventorySnapshot(
            org_id=org_id,
            server_id=srv.id,
            agent_id=agent_id,
            snapshot_hash=snap_hash,
            tool_count=active_count,
            added_count=added,
            modified_count=modified,
            removed_count=removed,
            summary_json=json.dumps({"tools": [n for n, _ in snap_payload]}),
        )
    )

    run = MCPDiscoveryRun(
        org_id=org_id,
        server_id=srv.id,
        agent_id=agent_id,
        source=source_attribution,
        status="removed" if lifecycle_state == "removed" else ("partial" if clean_errors else "succeeded"),
        protocol_version=protocol_version,
        tools_discovered=active_count,
        tools_added=added,
        tools_modified=modified,
        tools_removed=removed,
        errors_json=json.dumps(clean_errors),
        started_at=now,
        finished_at=now,
    )
    db.add(run)
    db.flush()

    return IngestionStats(
        server=srv,
        added=added,
        modified=modified,
        removed=removed,
        total_active=active_count,
        discovery_run_id=run.id,
    )


def _build_server_model_from_inventory(db: Session, org_id: str, server: MCPServer) -> ServerModel:
    active_tools = (
        db.execute(
            select(MCPTool)
            .where(
                MCPTool.org_id == org_id,
                MCPTool.server_id == server.id,
                MCPTool.status == "active",
            )
            .order_by(MCPTool.name.asc())
        )
        .scalars()
        .all()
    )
    try:
        transport_enum = Transport(server.transport)
    except ValueError:
        transport_enum = Transport.UNKNOWN

    tool_models = [
        ToolModel(
            server=server.name,
            name=t.name,
            title=t.title,
            description=t.description,
            input_schema=json.loads(t.input_schema_json or "{}"),
            output_schema=json.loads(t.output_schema_json or "{}"),
            annotations=json.loads(t.annotations_json or "{}"),
        )
        for t in active_tools
    ]
    return ServerModel(
        name=server.name,
        transport=transport_enum,
        source_config=f"inventory:{server.client}:{server.id}",
        url=server.endpoint_url,
        tools=tool_models,
    )


def enqueue_inventory_server_scan(
    db: Session,
    queue: RedisJobQueue,
    *,
    org_id: str,
    server: MCPServer,
    actor_user_id: str | None = None,
    actor_api_key_id: str | None = None,
    enable_semantic: bool = False,
    idempotency_key: str | None = None,
) -> ScanJob:
    """Enqueue an inventory security assessment into the Redis background worker queue."""
    if idempotency_key:
        existing = db.execute(
            select(ScanJob).where(
                ScanJob.org_id == org_id,
                ScanJob.idempotency_key == idempotency_key,
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing

    srv_model = _build_server_model_from_inventory(db, org_id, server)
    public_payload = json.dumps(
        {
            "servers": [
                {
                    "name": srv_model.name,
                    "transport": srv_model.transport.value,
                    "source_config": srv_model.source_config,
                    "tools": [
                        {
                            "server": t.server,
                            "name": t.name,
                            "description": t.description,
                            "input_schema": t.input_schema,
                            "capabilities": [],
                        }
                        for t in srv_model.tools
                    ],
                }
            ],
            "enable_semantic": enable_semantic,
        }
    )
    manifest = ToolManifest(
        org_id=org_id,
        created_by_user_id=actor_user_id,
        name=server.name,
        content_hash=hashlib.sha256(public_payload.encode("utf-8")).hexdigest(),
        raw_json=public_payload,
    )
    db.add(manifest)
    db.flush()

    job = ScanJob(
        org_id=org_id,
        created_by_user_id=actor_user_id,
        manifest_id=manifest.id,
        inventory_server_id=server.id,
        status="queued",
        progress=0,
        attempt_count=0,
        max_attempts=3,
        idempotency_key=idempotency_key,
        scanner_version=__version__,
        mode="static",
        completeness="pending",
        result_json="{}",
    )
    db.add(job)
    server.status = "queued"
    db.flush()

    record_audit_event(
        db,
        org_id=org_id,
        action="inventory.server_scan_queued",
        resource_type="mcp_server",
        resource_id=server.id,
        actor_user_id=actor_user_id,
        actor_api_key_id=actor_api_key_id,
        metadata={"job_id": job.id},
    )
    db.commit()
    queue.enqueue(job.id)
    return job


def assess_inventory_server(
    db: Session,
    *,
    org_id: str,
    server: MCPServer,
    actor_user_id: str | None = None,
    actor_api_key_id: str | None = None,
    enable_semantic: bool = False,
) -> tuple[ScanJob, ScanResult]:
    """Synchronous fallback assessment when no Redis job queue is configured."""
    srv_model = _build_server_model_from_inventory(db, org_id, server)
    scanner = Scanner(
        settings=Settings(enable_semantic=enable_semantic, enable_dynamic=False),
        allow_live_enumeration=False,
    )
    result = scanner.scan_servers([srv_model])

    active_tools = (
        db.execute(
            select(MCPTool).where(
                MCPTool.org_id == org_id,
                MCPTool.server_id == server.id,
                MCPTool.status == "active",
            )
        )
        .scalars()
        .all()
    )
    cap_map = {t.name: [c.value for c in t.capabilities] for t in srv_model.tools}
    for row in active_tools:
        row.capabilities_json = json.dumps(cap_map.get(row.name, []))

    raw_manifest = srv_model.model_dump_json()
    manifest = ToolManifest(
        org_id=org_id,
        created_by_user_id=actor_user_id,
        name=server.name,
        content_hash=hashlib.sha256(raw_manifest.encode("utf-8")).hexdigest(),
        raw_json=raw_manifest,
    )
    db.add(manifest)
    db.flush()

    job = ScanJob(
        org_id=org_id,
        created_by_user_id=actor_user_id,
        manifest_id=manifest.id,
        inventory_server_id=server.id,
        status="succeeded",
        progress=100,
        attempt_count=1,
        max_attempts=1,
        scanner_version=result.scanner_version,
        mode=result.mode,
        completeness=result.completeness,
        rule_catalog_version=result.rule_catalog_version,
        risk_score=result.risk_score,
        findings_hash=result.findings_hash(),
        skipped_checks_json=json.dumps(result.skipped_checks),
        errors_json=json.dumps(result.errors),
        result_json="{}",
        started_at=result.started_at,
        finished_at=result.finished_at,
    )
    db.add(job)
    db.flush()

    result.scan_id = job.id
    job.result_json = result.model_dump_json()

    for finding in result.all_findings():
        db.add(
            FindingRecord(
                org_id=org_id,
                scan_id=job.id,
                stable_id=finding.stable_id(),
                rule_id=finding.rule_id,
                owasp_mcp_id=finding.owasp_mcp_id,
                severity=finding.severity.value,
                confidence=finding.confidence,
                server=finding.server,
                tool=finding.tool,
                title=finding.title,
                message=finding.message,
                evidence_json=json.dumps(finding.evidence, default=str),
                ai_assisted=finding.ai_assisted,
            )
        )
        if finding.severity.value in {"high", "critical"}:
            _emit_alert(
                db,
                org_id=org_id,
                server_id=server.id,
                scan_id=job.id,
                rule_id=finding.rule_id,
                alert_type="high_severity_finding",
                severity=finding.severity.value,
                title=f"[{finding.rule_id}] {finding.title}",
                message=finding.message,
                source="scanner",
                evidence={"tool": finding.tool, "rule_id": finding.rule_id},
            )

    if any(f.severity.value in {"high", "critical"} for f in result.all_findings()) or result.chains:
        _emit_alert(
            db,
            org_id=org_id,
            server_id=server.id,
            scan_id=job.id,
            alert_type="policy_violation",
            severity="critical"
            if any(f.severity.value == "critical" for f in result.all_findings())
            else "high",
            title=f"Security policy threshold exceeded on '{server.name}'",
            message="Assessment detected findings or cross-tool attack paths violating policy.",
            source="policy_engine",
            evidence={"risk_score": result.risk_score, "attack_paths": len(result.chains)},
        )

    sarif_text = json.dumps(to_sarif(result))
    db.add(
        ReportRecord(
            org_id=org_id,
            scan_id=job.id,
            format="sarif",
            content_hash=hashlib.sha256(sarif_text.encode("utf-8")).hexdigest(),
            content_text=sarif_text,
        )
    )

    server.last_scan_id = job.id
    server.risk_score = result.risk_score
    server.status = "assessed"

    record_audit_event(
        db,
        org_id=org_id,
        action="inventory.server_assessed",
        resource_type="mcp_server",
        resource_id=server.id,
        actor_user_id=actor_user_id,
        actor_api_key_id=actor_api_key_id,
        metadata={"scan_id": job.id, "risk_score": result.risk_score},
    )
    db.flush()
    return job, result


def mark_stale_servers(
    db: Session,
    *,
    org_id: str | None = None,
    stale_after_hours: int = 24,
) -> int:
    """Mark servers not rediscovered within ``stale_after_hours`` as ``stale`` (retaining history)."""
    cutoff = datetime.now(UTC) - timedelta(hours=stale_after_hours)
    stmt = select(MCPServer).where(MCPServer.status.notin_(["removed", "stale"]))
    if org_id is not None:
        stmt = stmt.where(MCPServer.org_id == org_id)
    rows = db.execute(stmt).scalars().all()
    marked = 0
    for srv in rows:
        last_seen = srv.last_discovery_at
        if last_seen is None:
            continue
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=UTC)
        if last_seen < cutoff:
            srv.status = "stale"
            marked += 1
    if marked:
        db.flush()
    return marked
