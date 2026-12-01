"""Asynchronous Redis-backed static scan worker with retries, cancellation, and DLQ."""

from __future__ import annotations

import concurrent.futures
import json
from datetime import UTC, datetime, timedelta

from redis import Redis
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from mcpscan.alerting import emit_or_correlate_alert
from mcpscan.api.validation import PublicScanRequest
from mcpscan.config import Settings
from mcpscan.db.models import (
    FindingRecord,
    MCPServer,
    MCPTool,
    ReportRecord,
    ScanJob,
    ToolManifest,
)
from mcpscan.logging_utils import get_logger
from mcpscan.models import ScanResult
from mcpscan.report import to_sarif
from mcpscan.scanner import Scanner
from mcpscan.version import __version__

_logger = get_logger("mcpscan.worker")

QUEUE_KEY = "mcpscan:jobs:queue"
DLQ_KEY = "mcpscan:jobs:dlq"


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


class RedisJobQueue:
    """Redis-backed FIFO job queue, DLQ, and per-tenant concurrency limiter."""

    def __init__(self, client: Redis) -> None:
        self._client = client

    def enqueue(self, job_id: str) -> None:
        self._client.lpush(QUEUE_KEY, job_id)

    def pop(self, timeout: int = 0) -> str | None:
        if timeout <= 0:
            raw = self._client.rpop(QUEUE_KEY)
            return str(raw) if raw is not None else None
        item = self._client.brpop([QUEUE_KEY], timeout=timeout)
        if item is None:
            return None
        _, val = item
        return str(val)

    def send_to_dlq(self, job_id: str, reason: str) -> None:
        payload = json.dumps(
            {
                "job_id": job_id,
                "reason": reason[:512],
                "failed_at": datetime.now(UTC).isoformat(),
            }
        )
        self._client.lpush(DLQ_KEY, payload)

    def dlq_length(self) -> int:
        return int(self._client.llen(DLQ_KEY))

    def acquire_org_slot(self, org_id: str, max_concurrent: int, ttl_seconds: int = 120) -> bool:
        key = f"mcpscan:conc:{org_id}"
        count = int(self._client.incr(key))
        self._client.expire(key, ttl_seconds)
        if count > max_concurrent:
            self._client.decr(key)
            return False
        return True

    def release_org_slot(self, org_id: str) -> None:
        key = f"mcpscan:conc:{org_id}"
        val = int(self._client.decr(key))
        if val <= 0:
            self._client.delete(key)


class ScanWorker:
    """Processes queued static ScanJobs from Redis + SQLAlchemy."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        queue: RedisJobQueue,
        settings: Settings | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.queue = queue
        self.settings = settings or Settings()

    def recover_orphaned_jobs(self) -> int:
        """Re-enqueue queued or stale running jobs on worker startup without losing work."""
        now = datetime.now(UTC)
        stale_cutoff = now - timedelta(seconds=self.settings.job_timeout_seconds * 2)
        recovered = 0
        with self.session_factory() as db:
            jobs = (
                db.execute(select(ScanJob).where(ScanJob.status.in_(["queued", "running"])))
                .scalars()
                .all()
            )
            for job in jobs:
                if job.expires_at is not None and _ensure_utc(job.expires_at) <= now:
                    job.status = "expired"
                    job.finished_at = now
                    continue
                if job.status == "running" and _ensure_utc(job.started_at) > stale_cutoff:
                    continue
                job.status = "queued"
                job.progress = 0
                self.queue.enqueue(job.id)
                recovered += 1
            db.commit()
        return recovered

    def process_one(self, timeout: int = 0) -> str | None:
        job_id = self.queue.pop(timeout=timeout)
        if job_id is None:
            return None
        return self.process_job(job_id)

    def _run_static_scan(self, payload: PublicScanRequest) -> ScanResult:
        scan_settings = Settings(
            enable_semantic=payload.enable_semantic,
            enable_dynamic=False,
            allow_remote_llm=self.settings.allow_remote_llm,
        )
        scanner = Scanner(settings=scan_settings, allow_live_enumeration=False)
        servers = payload.to_server_models()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(scanner.scan_servers, servers)
            return fut.result(timeout=self.settings.job_timeout_seconds)

    def process_job(self, job_id: str) -> str:
        now = datetime.now(UTC)
        with self.session_factory() as db:
            job = db.get(ScanJob, job_id)
            if job is None:
                return "missing"
            if job.status in {"succeeded", "failed", "canceled", "expired"}:
                return job.status
            if job.cancel_requested:
                job.status = "canceled"
                job.finished_at = now
                db.commit()
                return "canceled"
            if job.expires_at is not None and _ensure_utc(job.expires_at) <= now:
                job.status = "expired"
                job.finished_at = now
                db.commit()
                return "expired"

            org_id = job.org_id
            manifest_id = job.manifest_id

        if not self.queue.acquire_org_slot(
            org_id,
            max_concurrent=self.settings.max_concurrent_jobs_per_org,
        ):
            self.queue.enqueue(job_id)
            return "requeued_concurrency"

        try:
            with self.session_factory() as db:
                job = db.get(ScanJob, job_id)
                if job is None:
                    return "missing"
                job.status = "running"
                job.progress = 15
                job.attempt_count += 1
                job.started_at = datetime.now(UTC)
                job.scanner_version = __version__
                db.commit()

                manifest = db.get(ToolManifest, manifest_id) if manifest_id else None
                if manifest is None:
                    raise ValueError("Associated ToolManifest is missing.")
                payload = PublicScanRequest.model_validate_json(manifest.raw_json)

            result = self._run_static_scan(payload)
            result.scan_id = job_id

            with self.session_factory() as db:
                job = db.get(ScanJob, job_id)
                if job is None:
                    return "missing"
                if job.cancel_requested:
                    job.status = "canceled"
                    job.finished_at = datetime.now(UTC)
                    db.commit()
                    return "canceled"

                # Clear any partial findings from an aborted prior attempt so there are no duplicates.
                db.execute(delete(FindingRecord).where(FindingRecord.scan_id == job.id))
                db.execute(delete(ReportRecord).where(ReportRecord.scan_id == job.id))

                for f in result.all_findings():
                    db.add(
                        FindingRecord(
                            org_id=job.org_id,
                            scan_id=job.id,
                            stable_id=f.stable_id(),
                            rule_id=f.rule_id,
                            owasp_mcp_id=f.owasp_mcp_id,
                            severity=f.severity.value,
                            confidence=f.confidence,
                            server=f.server,
                            tool=f.tool,
                            title=f.title,
                            message=f.message,
                            evidence_json=json.dumps(f.evidence, default=str),
                            ai_assisted=f.ai_assisted,
                        )
                    )

                import hashlib

                sarif_text = json.dumps(to_sarif(result))
                db.add(
                    ReportRecord(
                        org_id=job.org_id,
                        scan_id=job.id,
                        format="sarif",
                        content_hash=hashlib.sha256(sarif_text.encode("utf-8")).hexdigest(),
                        content_text=sarif_text,
                    )
                )
                job.status = "succeeded"
                job.progress = 100
                job.mode = result.mode
                job.completeness = result.completeness
                job.scanner_version = result.scanner_version
                job.rule_catalog_version = result.rule_catalog_version
                job.risk_score = result.risk_score
                job.findings_hash = result.findings_hash()
                job.skipped_checks_json = json.dumps(result.skipped_checks)
                job.errors_json = json.dumps(result.errors)
                job.result_json = result.model_dump_json()
                job.finished_at = datetime.now(UTC)

                if job.inventory_server_id:
                    inv_srv = db.get(MCPServer, job.inventory_server_id)
                    if inv_srv is not None:
                        inv_srv.last_scan_id = job.id
                        inv_srv.risk_score = result.risk_score
                        inv_srv.status = "assessed"
                        cap_map = {
                            t.name: [c.value for c in t.capabilities]
                            for s in result.servers
                            for t in s.tools
                        }
                        inv_tools = (
                            db.execute(
                                select(MCPTool).where(
                                    MCPTool.org_id == job.org_id,
                                    MCPTool.server_id == inv_srv.id,
                                )
                            )
                            .scalars()
                            .all()
                        )
                        for trow in inv_tools:
                            if trow.name in cap_map:
                                trow.capabilities_json = json.dumps(cap_map[trow.name])
                        for f in result.all_findings():
                            if f.severity.value in {"high", "critical"}:
                                emit_or_correlate_alert(
                                    db,
                                    org_id=job.org_id,
                                    server_id=inv_srv.id,
                                    scan_id=job.id,
                                    rule_id=f.rule_id,
                                    alert_type="high_severity_finding",
                                    severity=f.severity.value,
                                    title=f"[{f.rule_id}] {f.title}",
                                    message=f.message,
                                    evidence={"tool": f.tool, "rule_id": f.rule_id},
                                    source="worker",
                                )
                        if any(f.severity.value in {"high", "critical"} for f in result.all_findings()) or result.chains:
                            emit_or_correlate_alert(
                                db,
                                org_id=job.org_id,
                                server_id=inv_srv.id,
                                scan_id=job.id,
                                alert_type="policy_violation",
                                severity="critical"
                                if any(f.severity.value == "critical" for f in result.all_findings())
                                else "high",
                                title=f"Security policy threshold exceeded on '{inv_srv.name}'",
                                message="Background assessment detected policy-violating findings or toxic flows.",
                                evidence={"risk_score": result.risk_score, "attack_paths": len(result.chains)},
                                source="policy_engine",
                            )

                db.commit()
                return "succeeded"

        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            _logger.error(
                "Worker job execution failed",
                extra={"structured_extra": {"job_id": job_id, "error": err_msg}},
            )
            with self.session_factory() as db:
                job = db.get(ScanJob, job_id)
                if job is None:
                    return "missing"
                errors: list[str] = json.loads(job.errors_json or "[]")
                errors.append(f"attempt {job.attempt_count}: {err_msg}")
                job.errors_json = json.dumps(errors)
                if job.attempt_count < job.max_attempts and not job.cancel_requested:
                    job.status = "queued"
                    job.progress = 0
                    db.commit()
                    self.queue.enqueue(job_id)
                    return "retried"
                job.status = "canceled" if job.cancel_requested else "failed"
                job.finished_at = datetime.now(UTC)
                db.commit()
                if job.status == "failed":
                    self.queue.send_to_dlq(job_id, err_msg)
                return job.status
        finally:
            self.queue.release_org_slot(org_id)


def main() -> None:  # pragma: no cover - CLI worker entrypoint
    from mcpscan.db.session import create_db_engine, create_session_factory

    settings = Settings()
    if not settings.database_url or not settings.redis_url:
        raise SystemExit("MCPSCAN_DATABASE_URL and MCPSCAN_REDIS_URL must be set.")
    engine = create_db_engine(settings.database_url)
    factory = create_session_factory(engine)
    redis_client = Redis.from_url(settings.redis_url, decode_responses=True)
    worker = ScanWorker(factory, RedisJobQueue(redis_client), settings=settings)
    recovered = worker.recover_orphaned_jobs()
    _logger.info("Worker started", extra={"structured_extra": {"recovered_jobs": recovered}})
    while True:
        worker.process_one(timeout=5)


if __name__ == "__main__":  # pragma: no cover
    main()
