"""Asynchronous scan job orchestration, cancellation, report download, and diff routes."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from mcpscan.api.deps import (
    AuthContext,
    get_db,
    get_runtime_settings,
    record_audit_event,
    require_role,
)
from mcpscan.api.routes_scans import _enforce_daily_scan_quota
from mcpscan.api.validation import PublicScanRequest
from mcpscan.db.models import OrgRole, ScanJob, ToolManifest
from mcpscan.diff import explain_scan_diff
from mcpscan.graph import build_capability_graph
from mcpscan.models import ScanResult
from mcpscan.report import graph_to_mermaid, to_sarif
from mcpscan.report.html import render_html
from mcpscan.report.sanitize import to_safe_csv
from mcpscan.version import __version__
from mcpscan.worker import RedisJobQueue

router = APIRouter(tags=["jobs"])


def _get_job_queue(request: Request) -> RedisJobQueue:
    queue: RedisJobQueue | None = getattr(request.app.state, "job_queue", None)
    if queue is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Async job queue is not configured on this server.",
        )
    return queue


def _job_summary(job: ScanJob) -> dict[str, Any]:
    return {
        "job_id": job.id,
        "org_id": job.org_id,
        "status": job.status,
        "progress": job.progress,
        "attempt_count": job.attempt_count,
        "max_attempts": job.max_attempts,
        "cancel_requested": job.cancel_requested,
        "idempotency_key": job.idempotency_key,
        "scanner_version": job.scanner_version,
        "rule_catalog_version": job.rule_catalog_version,
        "completeness": job.completeness,
        "risk_score": job.risk_score,
        "findings_hash": job.findings_hash,
        "errors": json.loads(job.errors_json or "[]"),
        "expires_at": job.expires_at.isoformat() if job.expires_at else None,
        "started_at": job.started_at.isoformat(),
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
        "created_at": job.created_at.isoformat(),
    }


@router.post("/api/v1/jobs")
def create_async_job(
    payload: PublicScanRequest,
    request: Request,
    response: Response,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
    db: Annotated[Session, Depends(get_db)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key", max_length=128)] = None,
) -> dict[str, Any]:
    if idempotency_key:
        existing = db.execute(
            select(ScanJob).where(
                ScanJob.org_id == auth.org_id,
                ScanJob.idempotency_key == idempotency_key,
            )
        ).scalar_one_or_none()
        if existing is not None:
            response.status_code = status.HTTP_200_OK
            return _job_summary(existing)

    _enforce_daily_scan_quota(request, auth)
    queue = _get_job_queue(request)
    settings = get_runtime_settings(request)

    raw_payload = payload.model_dump_json()
    payload_hash = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()
    manifest = ToolManifest(
        org_id=auth.org_id,
        created_by_user_id=auth.user_id,
        name=payload.servers[0].name if payload.servers else "manifest",
        content_hash=payload_hash,
        raw_json=raw_payload,
    )
    db.add(manifest)
    db.flush()

    now = datetime.now(UTC)
    job = ScanJob(
        org_id=auth.org_id,
        created_by_user_id=auth.user_id,
        manifest_id=manifest.id,
        status="queued",
        progress=0,
        attempt_count=0,
        max_attempts=settings.job_max_attempts,
        idempotency_key=idempotency_key,
        scanner_version=__version__,
        mode="static",
        completeness="pending",
        expires_at=now + timedelta(seconds=settings.job_ttl_seconds),
        result_json="{}",
    )
    db.add(job)
    db.flush()

    record_audit_event(
        db,
        org_id=auth.org_id,
        action="job.created",
        resource_type="scan_job",
        resource_id=job.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
        metadata={"idempotency_key": idempotency_key},
    )
    db.commit()

    try:
        queue.enqueue(job.id)
    except RedisError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Job queue backend unavailable.",
        ) from exc

    response.status_code = status.HTTP_202_ACCEPTED
    return _job_summary(job)


@router.get("/api/v1/jobs")
def list_jobs(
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
        "items": [_job_summary(j) for j in jobs],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/api/v1/jobs/{job_id}")
def get_job(
    job_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    job = db.execute(
        select(ScanJob).where(ScanJob.id == job_id, ScanJob.org_id == auth.org_id)
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    data = _job_summary(job)
    if job.status == "succeeded" and job.result_json and job.result_json != "{}":
        data["result"] = json.loads(job.result_json)
    return data


@router.post("/api/v1/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ANALYST))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    job = db.execute(
        select(ScanJob).where(ScanJob.id == job_id, ScanJob.org_id == auth.org_id)
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    if job.status in {"succeeded", "failed", "canceled", "expired"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot cancel job in terminal state '{job.status}'.",
        )
    job.cancel_requested = True
    if job.status == "queued":
        job.status = "canceled"
        job.finished_at = datetime.now(UTC)
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="job.canceled",
        resource_type="scan_job",
        resource_id=job.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return _job_summary(job)


@router.get("/api/v1/jobs/{job_id}/report")
def download_job_report(
    job_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
    fmt: Annotated[str, Query(pattern="^(json|sarif|html|mermaid|csv)$")] = "json",
    download: Annotated[bool, Query()] = False,
) -> Response:
    job = db.execute(
        select(ScanJob).where(ScanJob.id == job_id, ScanJob.org_id == auth.org_id)
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    if job.status != "succeeded":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Report unavailable while job status is '{job.status}'.",
        )

    result = ScanResult.model_validate_json(job.result_json)
    headers: dict[str, str] = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="mcpscan-{job.id}.{fmt}"'

    if fmt == "sarif":
        return JSONResponse(content=to_sarif(result), headers=headers)
    if fmt == "html":
        tools = [t for s in result.servers for t in s.tools]
        mermaid = graph_to_mermaid(build_capability_graph(tools))
        headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:;"
        )
        return HTMLResponse(content=render_html(result, mermaid), headers=headers)
    if fmt == "mermaid":
        tools = [t for s in result.servers for t in s.tools]
        return PlainTextResponse(
            content=graph_to_mermaid(build_capability_graph(tools)), headers=headers
        )
    if fmt == "csv":
        return Response(content=to_safe_csv(result), media_type="text/csv", headers=headers)
    return Response(
        content=result.model_dump_json(), media_type="application/json", headers=headers
    )


class ScanDiffRequest(BaseModel):
    base_scan_id: str = Field(min_length=1, max_length=64)
    head_scan_id: str = Field(min_length=1, max_length=64)


@router.post("/api/v1/scans/diff")
def diff_tenant_scans(
    payload: ScanDiffRequest,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.VIEWER))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    base_job = db.execute(
        select(ScanJob).where(ScanJob.id == payload.base_scan_id, ScanJob.org_id == auth.org_id)
    ).scalar_one_or_none()
    head_job = db.execute(
        select(ScanJob).where(ScanJob.id == payload.head_scan_id, ScanJob.org_id == auth.org_id)
    ).scalar_one_or_none()
    if base_job is None or head_job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if base_job.result_json in ("", "{}") or head_job.result_json in ("", "{}"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Both scans must have completed results to diff.",
        )

    base_res = ScanResult.model_validate_json(base_job.result_json)
    head_res = ScanResult.model_validate_json(head_job.result_json)
    return explain_scan_diff(base_res, head_res)
