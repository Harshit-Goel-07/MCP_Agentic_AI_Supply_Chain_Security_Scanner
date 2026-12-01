"""FastAPI dependencies for multi-tenant auth, CSRF defense, RBAC, DB sessions, and Redis limits."""

from __future__ import annotations

import hmac
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from mcpscan.auth.email import EmailSender, NullEmailSender
from mcpscan.auth.security import hash_token
from mcpscan.config import Settings
from mcpscan.db.models import (
    ApiCredential,
    AuditEvent,
    Membership,
    Organization,
    OrgRole,
    SessionToken,
    User,
)
from mcpscan.rate_limit import RateLimitBackendError, RedisRateLimiter

SESSION_COOKIE_NAME = "mcpscan_session"


@dataclass(frozen=True)
class AuthContext:
    """Server-verified authentication and tenant context for a request."""

    org_id: str
    role: OrgRole
    user_id: str | None = None
    api_key_id: str | None = None
    auth_method: str = "api_key"  # "session" | "api_key" | "static_key" | "anonymous_dev"


def get_runtime_settings(request: Request) -> Settings:
    pinned: Settings | None = getattr(request.app.state, "settings", None)
    return pinned if pinned is not None else Settings()


def get_db(request: Request) -> Iterator[Session]:
    factory: sessionmaker[Session] | None = getattr(request.app.state, "session_factory", None)
    if factory is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured on this server.",
        )
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_email_sender(request: Request) -> EmailSender:
    sender: EmailSender | None = getattr(request.app.state, "email_sender", None)
    return sender if sender is not None else NullEmailSender()


def get_rate_limiter(request: Request) -> RedisRateLimiter | None:
    return getattr(request.app.state, "rate_limiter", None)


def enforce_rate_limit(
    request: Request,
    bucket_key: str,
    *,
    limit: int,
    window_seconds: int = 60,
) -> None:
    limiter = get_rate_limiter(request)
    if limiter is None:
        return
    try:
        res = limiter.check_rate_limit(bucket_key, limit=limit, window_seconds=window_seconds)
    except RateLimitBackendError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limit service unavailable.",
        ) from exc
    if not res.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded.",
            headers={"Retry-After": str(res.retry_after_seconds)},
        )


def record_audit_event(
    db: Session,
    *,
    org_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor_user_id: str | None = None,
    actor_api_key_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditEvent(
            org_id=org_id,
            actor_user_id=actor_user_id,
            actor_api_key_id=actor_api_key_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            metadata_json=json.dumps(metadata or {}, sort_keys=True),
        )
    )


def _extract_bearer_or_key(x_api_key: str | None, authorization: str | None) -> str | None:
    if x_api_key:
        return x_api_key.strip()
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() == "bearer" and token.strip():
            return token.strip()
    return None


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def require_auth(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
) -> AuthContext:
    """Authenticate via DB session cookie (with CSRF), DB org API key, or Phase 01 static key."""
    settings = get_runtime_settings(request)
    factory: sessionmaker[Session] | None = getattr(request.app.state, "session_factory", None)
    raw_key = _extract_bearer_or_key(x_api_key, authorization)
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)

    if factory is not None:
        with factory() as db:
            # 1. Organization-scoped API credential (explicit header takes precedence over cookie)
            if raw_key:
                cred = db.execute(
                    select(ApiCredential).where(
                        ApiCredential.key_hash == hash_token(raw_key),
                        ApiCredential.revoked_at.is_(None),
                    )
                ).scalar_one_or_none()
                now = datetime.now(UTC)
                if cred is not None and (
                    cred.expires_at is None or _ensure_utc(cred.expires_at) > now
                ):
                    org = db.get(Organization, cred.org_id)
                    if org is not None:
                        cred.last_used_at = now
                        db.commit()
                        enforce_rate_limit(
                            request,
                            f"org:{cred.org_id}",
                            limit=settings.rate_limit_api_per_minute,
                        )
                        return AuthContext(
                            org_id=cred.org_id,
                            role=OrgRole(cred.role),
                            api_key_id=cred.id,
                            auth_method="api_key",
                        )

            # 2. Cookie session authentication (requires CSRF token on mutating HTTP methods)
            if cookie_token and not raw_key:
                sess = db.execute(
                    select(SessionToken).where(
                        SessionToken.token_hash == hash_token(cookie_token),
                        SessionToken.revoked_at.is_(None),
                    )
                ).scalar_one_or_none()
                now = datetime.now(UTC)
                if sess is not None and _ensure_utc(sess.expires_at) > now:
                    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and (
                        not x_csrf_token
                        or not hmac.compare_digest(hash_token(x_csrf_token), sess.csrf_token_hash)
                    ):
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="Invalid or missing CSRF token.",
                        )
                    user = db.get(User, sess.user_id)
                    membership = db.execute(
                        select(Membership).where(
                            Membership.user_id == sess.user_id,
                            Membership.org_id == sess.org_id,
                        )
                    ).scalar_one_or_none()
                    if user is not None and user.is_active and membership is not None:
                        enforce_rate_limit(
                            request,
                            f"org:{sess.org_id}",
                            limit=settings.rate_limit_api_per_minute,
                        )
                        return AuthContext(
                            org_id=sess.org_id,
                            role=OrgRole(membership.role),
                            user_id=user.id,
                            auth_method="session",
                        )

        # If DB mode is active and static api_key is also configured, allow static key fallback
        if settings.api_key and raw_key and hmac.compare_digest(raw_key, settings.api_key):
            return AuthContext(org_id="default", role=OrgRole.ADMIN, auth_method="static_key")

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Phase 01 standalone mode (no DB configured)
    if not settings.api_key:
        if settings.allow_unauthenticated_api:
            return AuthContext(org_id="default", role=OrgRole.ADMIN, auth_method="anonymous_dev")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured on this server.",
        )

    if not raw_key or not hmac.compare_digest(raw_key, settings.api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return AuthContext(org_id="default", role=OrgRole.ADMIN, auth_method="static_key")


def require_role(min_role: OrgRole) -> Callable[[AuthContext], AuthContext]:
    """Dependency enforcing minimum organization RBAC role."""

    def _checker(auth: Annotated[AuthContext, Depends(require_auth)]) -> AuthContext:
        if auth.role.rank < min_role.rank:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {min_role.value} role or higher.",
            )
        return auth

    return _checker
