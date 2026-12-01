"""Tenant-scoped persistent scan, history, and report export routes."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import anyio
import anyio.to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from mcpscan.api.deps import (
    AuthContext,
    get_db,
    get_rate_limiter,
    get_runtime_settings,
    record_audit_event,
    require_role,
)
from mcpscan.api.validation import PublicScanRequest
from mcpscan.config import Settings
from mcpscan.db.models import (
    FindingRecord,
    FindingSuppression,
    Organization,
    OrgRole,
    ReportRecord,
    ScanJob,
    ToolManifest,
)
from mcpscan.graph import build_capability_graph
from mcpscan.logging_utils import get_logger
from mcpscan.models import ScanResult
from mcpscan.rate_limit import RateLimitBackendError
from mcpscan.report import graph_to_mermaid, to_sarif
from mcpscan.report.html import render_html
from mcpscan.scanner import Scanner

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])
_logger = get_logger("mcpscan.api.scans")


async def _execute_static_scan(
    payload: PublicScanRequest,
    runtime_settings: Settings,
) -> ScanResult:
    scan_settings = Settings(
        enable_semantic=payload.enable_semantic,
        enable_dynamic=False,
        allow_remote_llm=runtime_settings.allow_remote_llm,
        llm_provider=runtime_settings.llm_provider,
        llm_model=runtime_settings.llm_model,
        llm_endpoint=runtime_settings.llm_endpoint,
        llm_api_key=runtime_settings.llm_api_key,
    )
    scanner = Scanner(settings=scan_settings, allow_live_enumeration=False)
    servers = payload.to_server_models()
    try:
        with anyio.fail_after(runtime_settings.api_scan_timeout_seconds):
            return await anyio.to_thread.run_sync(
                scanner.scan_servers,
                servers,
                abandon_on_cancel=True,
            )
    except TimeoutError as exc:
        _logger.warning(
            "API scan timed out",
            extra={
                "structured_extra": {"timeout_seconds": runtime_settings.api_scan_timeout_seconds}
            },
        )
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Scan exceeded maximum allowed execution time.",
        ) from exc


def _persist_scan_if_db(
    request: Request,
    auth: AuthContext,
    payload: PublicScanRequest,
    result: ScanResult,
) -> None:
    factory: sessionmaker[Session] | None = getattr(request.app.state, "session_factory", None)
    if factory is None:
        return

    raw_payload = payload.model_dump_json()
    payload_hash = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()

    with factory() as db:
        manifest = ToolManifest(
            org_id=auth.org_id,
            created_by_user_id=auth.user_id,
            name=payload.servers[0].name if payload.servers else "manifest",
            content_hash=payload_hash,
            raw_json=raw_payload,
        )
        db.add(manifest)
        db.flush()

        job = ScanJob(
            org_id=auth.org_id,
            created_by_user_id=auth.user_id,
            manifest_id=manifest.id,
            status="completed",
            mode=result.mode,
            completeness=result.completeness,
            rule_catalog_version=result.rule_catalog_version,
            risk_score=result.risk_score,
            findings_hash=result.findings_hash(),
            skipped_checks_json=json.dumps(result.skipped_checks),
            errors_json=json.dumps(result.errors),
            result_json=result.model_dump_json(),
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
                    org_id=auth.org_id,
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

        sarif_text = json.dumps(to_sarif(result))
        db.add(
            ReportRecord(
                org_id=auth.org_id,
                scan_id=job.id,
                format="sarif",
                content_hash=hashlib.sha256(sarif_text.encode("utf-8")).hexdigest(),
                content_text=sarif_text,
            )
        )
        record_audit_event(
            db,
            org_id=auth.org_id,
            action="scan.created",
            resource_type="scan_job",
            resource_id=job.id,
            actor_user_id=auth.user_id,
            actor_api_key_id=auth.api_key_id,
            metadata={"risk_score": result.risk_score, "completeness": result.completeness},
        )
        db.commit()


def _enforce_daily_scan_quota(request: Request, auth: AuthContext) -> None:
    limiter = get_rate_limiter(request)
    if limiter is None:
        return
    settings = get_runtime_settings(request)
    daily_limit = settings.default_org_daily_scan_quota
    factory: sessionmaker[Session] | None = getattr(request.app.state, "session_factory", None)
    if factory is not None:
        with factory() as db:
            org = db.get(Organization, auth.org_id)
            if org is not None:
                daily_limit = org.plan_quota_scans_per_day
    try:
        quota = limiter.check_and_increment_daily_quota(auth.org_id, daily_limit=daily_limit)
    except RateLimitBackendError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Quota service unavailable.",
        ) from exc
    if not quota.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Organization daily scan quota exceeded.",
            headers={"Retry-After": str(quota.retry_after_seconds)},
        )


@router.post("", response_model=ScanResult)
async def create_scan(
    payload: PublicScanRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
) -> ScanResult:
    _enforce_daily_scan_quota(request, auth)
    settings = get_runtime_settings(request)
    result = await _execute_static_scan(payload, settings)
    _persist_scan_if_db(request, auth, payload, result)
    return result


@router.post("/sarif")
async def create_scan_sarif(
    payload: PublicScanRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
) -> dict[str, Any]:
    _enforce_daily_scan_quota(request, auth)
    settings = get_runtime_settings(request)
    result = await _execute_static_scan(payload, settings)
    _persist_scan_if_db(request, auth, payload, result)
    return to_sarif(result)


@router.get("")
def list_scans(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    total = db.execute(
        select(func.count()).select_from(ScanJob).where(ScanJob.org_id == auth.org_id)
    ).scalar_one()
    jobs = (
        db.execute(
            select(ScanJob)
            .where(ScanJob.org_id == auth.org_id)
            .order_by(ScanJob.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "scan_id": j.id,
                "status": j.status,
                "mode": j.mode,
                "completeness": j.completeness,
                "rule_catalog_version": j.rule_catalog_version,
                "risk_score": j.risk_score,
                "findings_hash": j.findings_hash,
                "started_at": j.started_at.isoformat(),
                "finished_at": j.finished_at.isoformat() if j.finished_at else None,
            }
            for j in jobs
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


class CreateSuppressionRequest(BaseModel):
    stable_id: str | None = Field(default=None, max_length=32)
    rule_id: str | None = Field(default=None, max_length=64)
    reason: str = Field(min_length=3, max_length=500)
    expires_in_days: int = Field(default=30, ge=1, le=365)

    @model_validator(mode="after")
    def _require_target(self) -> CreateSuppressionRequest:
        if not self.stable_id and not self.rule_id:
            raise ValueError("Provide either stable_id or rule_id.")
        return self


@router.post("/suppressions", status_code=status.HTTP_201_CREATED)
def create_suppression(
    payload: CreateSuppressionRequest,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    expires_at = datetime.now(UTC) + timedelta(days=payload.expires_in_days)
    rec = FindingSuppression(
        org_id=auth.org_id,
        created_by_user_id=auth.user_id,
        stable_id=payload.stable_id,
        rule_id=payload.rule_id,
        reason=payload.reason.strip(),
        expires_at=expires_at,
    )
    db.add(rec)
    db.flush()
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="suppression.created",
        resource_type="finding_suppression",
        resource_id=rec.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
        metadata={
            "stable_id": rec.stable_id,
            "rule_id": rec.rule_id,
            "expires_at": expires_at.isoformat(),
        },
    )
    return {
        "id": rec.id,
        "stable_id": rec.stable_id,
        "rule_id": rec.rule_id,
        "reason": rec.reason,
        "expires_at": expires_at.isoformat(),
    }


@router.get("/suppressions")
def list_suppressions(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(FindingSuppression)
            .where(FindingSuppression.org_id == auth.org_id)
            .order_by(FindingSuppression.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "stable_id": r.stable_id,
                "rule_id": r.rule_id,
                "reason": r.reason,
                "expires_at": r.expires_at.isoformat(),
                "revoked_at": r.revoked_at.isoformat() if r.revoked_at else None,
            }
            for r in rows
        ]
    }


@router.get("/{scan_id}", response_model=ScanResult)
def get_scan(
    scan_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> ScanResult:
    job = db.execute(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.org_id == auth.org_id)
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return ScanResult.model_validate_json(job.result_json)


@router.get("/{scan_id}/report")
def export_scan_report(
    scan_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    fmt: Annotated[str, Query(pattern="^(json|sarif|html|mermaid)$")] = "json",
) -> Response:
    job = db.execute(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.org_id == auth.org_id)
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    result = ScanResult.model_validate_json(job.result_json)
    tools = [t for s in result.servers for t in s.tools]
    mermaid = graph_to_mermaid(build_capability_graph(tools))

    if fmt == "sarif":
        return Response(content=json.dumps(to_sarif(result)), media_type="application/sarif+json")
    if fmt == "html":
        return HTMLResponse(content=render_html(result, mermaid))
    if fmt == "mermaid":
        return PlainTextResponse(content=mermaid)
    return Response(content=result.model_dump_json(), media_type="application/json")


@router.delete("/{scan_id}")
def delete_scan(
    scan_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    job = db.execute(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.org_id == auth.org_id)
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    db.delete(job)
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="scan.deleted",
        resource_type="scan_job",
        resource_id=scan_id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return {"status": "deleted"}
