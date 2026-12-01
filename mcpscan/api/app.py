"""FastAPI application (server mode).

Exposes hardened static-only scanning, multi-tenant auth, RBAC, persistent scans,
rule catalog, and SARIF/HTML/Mermaid report export.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from redis import Redis
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker
from starlette.middleware.trustedhost import TrustedHostMiddleware

from mcpscan.api.deps import require_auth
from mcpscan.api.middleware import (
    BodySizeLimitMiddleware,
    BodyTooLargeError,
    SecurityHeadersMiddleware,
)
from mcpscan.api.routes_agents import router as agents_router
from mcpscan.api.routes_alerts import router as alerts_router
from mcpscan.api.routes_auth import router as auth_router
from mcpscan.api.routes_gateway import router as gateway_router
from mcpscan.api.routes_inventory import router as inventory_router
from mcpscan.api.routes_jobs import router as jobs_router
from mcpscan.api.routes_orgs import router as orgs_router
from mcpscan.api.routes_scans import router as scans_router
from mcpscan.auth.email import EmailSender, NullEmailSender, build_email_sender
from mcpscan.config import Settings
from mcpscan.db.session import create_db_engine, create_session_factory
from mcpscan.logging_utils import get_logger
from mcpscan.metrics import MetricsRegistry
from mcpscan.notifications import RedisNotificationQueue
from mcpscan.rate_limit import RedisRateLimiter
from mcpscan.rules.engine import load_catalog
from mcpscan.version import __version__
from mcpscan.worker import RedisJobQueue

_logger = get_logger("mcpscan.api")


def create_app(
    settings: Settings | None = None,
    *,
    session_factory: sessionmaker[Session] | None = None,
    rate_limiter: RedisRateLimiter | None = None,
    job_queue: RedisJobQueue | None = None,
    notification_queue: RedisNotificationQueue | None = None,
    email_sender: EmailSender | None = None,
) -> FastAPI:
    """Create and configure the hardened MCPScan FastAPI application."""
    base_settings = settings or Settings()

    if session_factory is None and base_settings.database_url:
        engine = create_db_engine(base_settings.database_url)
        session_factory = create_session_factory(engine)

    if (rate_limiter is None or job_queue is None or notification_queue is None) and base_settings.redis_url:
        redis_client: Redis = Redis.from_url(base_settings.redis_url, decode_responses=True)
        if rate_limiter is None:
            rate_limiter = RedisRateLimiter(
                redis_client,
                fail_closed=base_settings.rate_limit_fail_closed,
            )
        if job_queue is None:
            job_queue = RedisJobQueue(redis_client)
        if notification_queue is None:
            notification_queue = RedisNotificationQueue(redis_client)

    metrics = MetricsRegistry()
    application = FastAPI(title="MCPScan API", version=__version__)
    application.state.settings = settings
    application.state.session_factory = session_factory
    application.state.rate_limiter = rate_limiter
    application.state.job_queue = job_queue
    application.state.notification_queue = notification_queue
    resolved_email_sender = (
        email_sender if email_sender is not None else build_email_sender(base_settings)
    )
    if base_settings.environment == "production" and isinstance(resolved_email_sender, NullEmailSender):
        raise ValueError("NullEmailSender is forbidden in production.")
    application.state.email_sender = resolved_email_sender
    application.state.metrics = metrics

    @application.exception_handler(BodyTooLargeError)
    async def body_too_large_handler(_request: Request, exc: BodyTooLargeError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"detail": str(exc)},
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = request.scope.get("state", {}).get("request_id", "unknown")
        _logger.error(
            "Unhandled API exception",
            extra={
                "structured_extra": {
                    "request_id": request_id,
                    "path": request.url.path,
                    "method": request.method,
                    "error_type": type(exc).__name__,
                }
            },
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error.", "request_id": request_id},
        )

    @application.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @application.get("/readyz")
    def readyz(request: Request) -> JSONResponse:
        checks: dict[str, str] = {}
        ok = True
        sf: sessionmaker[Session] | None = getattr(request.app.state, "session_factory", None)
        if sf is not None:
            try:
                with sf() as db:
                    db.execute(text("SELECT 1"))
                checks["database"] = "ok"
            except Exception:
                checks["database"] = "error"
                ok = False
        rl = getattr(request.app.state, "rate_limiter", None)
        if rl is not None:
            try:
                rl._client.ping()
                checks["redis"] = "ok"
            except Exception:
                checks["redis"] = "error"
                ok = False
        code = status.HTTP_200_OK if ok else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(
            status_code=code, content={"status": "ready" if ok else "degraded", "checks": checks}
        )

    @application.get("/metrics")
    def prometheus_metrics() -> PlainTextResponse:
        return PlainTextResponse(
            content=metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @application.get("/api/v1/rules", dependencies=[Depends(require_auth)])
    def rules() -> dict[str, Any]:
        catalog = load_catalog()
        return catalog.model_dump(mode="json")

    application.include_router(auth_router)
    application.include_router(orgs_router)
    application.include_router(scans_router)
    application.include_router(jobs_router)
    application.include_router(agents_router)
    application.include_router(inventory_router)
    application.include_router(alerts_router)
    application.include_router(gateway_router)

    # Serve built React/Vite SPA if present (single-origin deployment).
    web_dist = Path(__file__).resolve().parents[2] / "web" / "dist"
    if web_dist.is_dir():
        assets_dir = web_dist / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="web_assets")

        @application.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/") or full_path == "healthz":
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")
            candidate = (web_dist / full_path).resolve()
            if full_path and candidate.is_file() and candidate.is_relative_to(web_dist.resolve()):
                return FileResponse(candidate)
            return FileResponse(web_dist / "index.html")

    if base_settings.cors_allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=base_settings.cors_allowed_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "X-API-Key",
                "X-CSRF-Token",
                "Idempotency-Key",
            ],
        )
    if base_settings.trusted_hosts and base_settings.trusted_hosts != ["*"]:
        application.add_middleware(TrustedHostMiddleware, allowed_hosts=base_settings.trusted_hosts)

    application.add_middleware(
        BodySizeLimitMiddleware,
        max_body_bytes=base_settings.api_max_body_bytes,
    )
    application.add_middleware(SecurityHeadersMiddleware, metrics=metrics)
    return application


app = create_app()
