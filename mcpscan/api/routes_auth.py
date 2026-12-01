"""Authentication, session, MFA, password recovery, and GDPR routes."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from mcpscan.api.deps import (
    SESSION_COOKIE_NAME,
    AuthContext,
    _ensure_utc,
    enforce_rate_limit,
    get_db,
    get_email_sender,
    get_runtime_settings,
    record_audit_event,
    require_auth,
)
from mcpscan.auth import (
    EmailMessage,
    EmailSender,
    generate_mfa_secret,
    generate_opaque_token,
    get_mfa_provisioning_uri,
    hash_password,
    hash_token,
    verify_mfa_code,
    verify_password,
)
from mcpscan.db.models import (
    AuditEvent,
    EmailToken,
    Membership,
    Organization,
    OrgRole,
    SessionToken,
    User,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base[:48]}-{generate_opaque_token()[:6].lower()}"


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    organization_name: str = Field(min_length=2, max_length=120)


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    mfa_code: str | None = Field(default=None, max_length=16)


class SwitchOrgRequest(BaseModel):
    org_id: str = Field(min_length=1, max_length=64)


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=12, max_length=128)


class MfaVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=16)


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    email_sender: Annotated[EmailSender, Depends(get_email_sender)],
) -> dict[str, Any]:
    settings = get_runtime_settings(request)
    enforce_rate_limit(
        request, f"auth:{_client_ip(request)}", limit=settings.rate_limit_auth_per_minute
    )

    email_norm = payload.email.lower().strip()
    existing = db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Email is already registered."
        )

    user = User(
        email=email_norm,
        password_hash=hash_password(payload.password),
        email_verified=False,
    )
    org = Organization(
        name=payload.organization_name.strip(),
        slug=_slugify(payload.organization_name),
        plan_quota_scans_per_day=settings.default_org_daily_scan_quota,
        retention_days=settings.default_org_retention_days,
    )
    db.add(user)
    db.add(org)
    db.flush()

    db.add(Membership(user_id=user.id, org_id=org.id, role=OrgRole.OWNER.value))

    raw_token = generate_opaque_token("verify_")
    db.add(
        EmailToken(
            user_id=user.id,
            purpose="verify_email",
            token_hash=hash_token(raw_token),
            expires_at=datetime.now(UTC) + timedelta(minutes=settings.email_token_ttl_minutes),
        )
    )
    record_audit_event(
        db,
        org_id=org.id,
        action="user.registered",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
    )
    email_sender.send(
        EmailMessage(
            to=email_norm,
            subject="Verify your MCPScan account",
            body_text="Use the verification token to activate your MCPScan account.",
            token=raw_token,
        )
    )
    res: dict[str, Any] = {
        "user_id": user.id,
        "org_id": org.id,
        "email_verified": False,
        "message": "Registration successful. Please verify your email before logging in.",
    }
    if settings.dev_return_email_tokens:
        res["dev_verification_token"] = raw_token
    db.commit()
    return res


@router.post("/verify-email")
def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    settings = get_runtime_settings(request)
    enforce_rate_limit(
        request, f"auth:{_client_ip(request)}", limit=settings.rate_limit_auth_per_minute
    )

    now = datetime.now(UTC)
    rec = db.execute(
        select(EmailToken).where(
            EmailToken.token_hash == hash_token(payload.token),
            EmailToken.purpose == "verify_email",
            EmailToken.used_at.is_(None),
        )
    ).scalar_one_or_none()
    if rec is None or _ensure_utc(rec.expires_at) <= now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired verification token."
        )

    user = db.get(User, rec.user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid verification token."
        )

    user.email_verified = True
    rec.used_at = now
    record_audit_event(
        db,
        org_id=None,
        action="user.email_verified",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
    )
    db.commit()
    return {"status": "verified"}


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    settings = get_runtime_settings(request)
    enforce_rate_limit(
        request, f"auth:{_client_ip(request)}", limit=settings.rate_limit_auth_per_minute
    )

    email_norm = payload.email.lower().strip()
    user = db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password."
        )
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")
    if not user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Email address is not verified."
        )

    if user.mfa_enabled and (
        not payload.mfa_code
        or not user.mfa_secret
        or not verify_mfa_code(user.mfa_secret, payload.mfa_code)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid MFA code required."
        )

    membership = (
        db.execute(
            select(Membership)
            .where(Membership.user_id == user.id)
            .order_by(Membership.created_at.asc())
        )
        .scalars()
        .first()
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="User has no organization membership."
        )

    raw_session = generate_opaque_token("sess_")
    raw_csrf = generate_opaque_token("csrf_")
    expires_at = datetime.now(UTC) + timedelta(hours=settings.session_ttl_hours)

    db.add(
        SessionToken(
            user_id=user.id,
            org_id=membership.org_id,
            token_hash=hash_token(raw_session),
            csrf_token_hash=hash_token(raw_csrf),
            expires_at=expires_at,
        )
    )
    record_audit_event(
        db,
        org_id=membership.org_id,
        action="user.login",
        resource_type="session",
        actor_user_id=user.id,
    )

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    db.commit()
    return {
        "user_id": user.id,
        "email": user.email,
        "org_id": membership.org_id,
        "role": membership.role,
        "csrf_token": raw_csrf,
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        sess = db.execute(
            select(SessionToken).where(SessionToken.token_hash == hash_token(cookie_token))
        ).scalar_one_or_none()
        if sess is not None:
            sess.revoked_at = datetime.now(UTC)
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="user.logout",
        resource_type="session",
        actor_user_id=auth.user_id,
    )
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@router.post("/switch-org")
def switch_org(
    payload: SwitchOrgRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    if auth.auth_method != "session" or not auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Session authentication required."
        )

    membership = db.execute(
        select(Membership).where(
            Membership.user_id == auth.user_id,
            Membership.org_id == payload.org_id,
        )
    ).scalar_one_or_none()
    if membership is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        sess = db.execute(
            select(SessionToken).where(SessionToken.token_hash == hash_token(cookie_token))
        ).scalar_one_or_none()
        if sess is not None:
            sess.org_id = membership.org_id

    return {"org_id": membership.org_id, "role": membership.role}


@router.post("/password-reset/request")
def request_password_reset(
    payload: PasswordResetRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    email_sender: Annotated[EmailSender, Depends(get_email_sender)],
) -> dict[str, str]:
    settings = get_runtime_settings(request)
    enforce_rate_limit(
        request, f"auth:{_client_ip(request)}", limit=settings.rate_limit_auth_per_minute
    )

    email_norm = payload.email.lower().strip()
    user = db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none()
    if user is not None and user.is_active:
        raw_token = generate_opaque_token("reset_")
        db.add(
            EmailToken(
                user_id=user.id,
                purpose="reset_password",
                token_hash=hash_token(raw_token),
                expires_at=datetime.now(UTC) + timedelta(minutes=settings.email_token_ttl_minutes),
            )
        )
        email_sender.send(
            EmailMessage(
                to=email_norm,
                subject="MCPScan password reset",
                body_text="Use the reset token to set a new password.",
                token=raw_token,
            )
        )
    return {"status": "if_account_exists_email_sent"}


@router.post("/password-reset/confirm")
def confirm_password_reset(
    payload: PasswordResetConfirm,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    settings = get_runtime_settings(request)
    enforce_rate_limit(
        request, f"auth:{_client_ip(request)}", limit=settings.rate_limit_auth_per_minute
    )

    now = datetime.now(UTC)
    rec = db.execute(
        select(EmailToken).where(
            EmailToken.token_hash == hash_token(payload.token),
            EmailToken.purpose == "reset_password",
            EmailToken.used_at.is_(None),
        )
    ).scalar_one_or_none()
    if rec is None or _ensure_utc(rec.expires_at) <= now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token."
        )

    user = db.get(User, rec.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid reset token.")

    user.password_hash = hash_password(payload.new_password)
    rec.used_at = now
    # Revoke all active sessions on password reset.
    active_sessions = (
        db.execute(
            select(SessionToken).where(
                SessionToken.user_id == user.id, SessionToken.revoked_at.is_(None)
            )
        )
        .scalars()
        .all()
    )
    for sess in active_sessions:
        sess.revoked_at = now
    record_audit_event(
        db,
        org_id=None,
        action="user.password_reset",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
    )
    return {"status": "password_updated"}


@router.post("/mfa/setup")
def mfa_setup(
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    if not auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="User session required."
        )
    user = db.get(User, auth.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    secret = generate_mfa_secret()
    user.mfa_secret = secret
    user.mfa_enabled = False
    return {
        "secret": secret,
        "provisioning_uri": get_mfa_provisioning_uri(secret, user.email),
    }


@router.post("/mfa/verify")
def mfa_verify(
    payload: MfaVerifyRequest,
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, bool]:
    if not auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="User session required."
        )
    user = db.get(User, auth.user_id)
    if user is None or not user.mfa_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="MFA setup not initiated."
        )
    if not verify_mfa_code(user.mfa_secret, payload.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid MFA code.")
    user.mfa_enabled = True
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="user.mfa_enabled",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
    )
    return {"mfa_enabled": True}


@router.get("/me")
def get_me(
    request: Request,
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if not auth.user_id:
        return {
            "user_id": None,
            "email": None,
            "org_id": auth.org_id,
            "role": auth.role.value,
            "auth_method": auth.auth_method,
        }
    user = db.get(User, auth.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    # Rotate CSRF token if authenticated via session cookie so page reloads stay functional.
    new_csrf: str | None = None
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token and auth.auth_method == "session":
        sess = db.execute(
            select(SessionToken).where(
                SessionToken.token_hash == hash_token(cookie_token),
                SessionToken.revoked_at.is_(None),
            )
        ).scalar_one_or_none()
        if sess is not None:
            new_csrf = generate_opaque_token("csrf_")
            sess.csrf_token_hash = hash_token(new_csrf)

    return {
        "user_id": user.id,
        "email": user.email,
        "org_id": auth.org_id,
        "role": auth.role.value,
        "email_verified": user.email_verified,
        "mfa_enabled": user.mfa_enabled,
        "auth_method": auth.auth_method,
        "csrf_token": new_csrf,
    }


@router.get("/me/export")
def gdpr_export_me(
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if not auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="User session required."
        )
    user = db.get(User, auth.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    memberships = (
        db.execute(select(Membership).where(Membership.user_id == user.id)).scalars().all()
    )
    events = (
        db.execute(
            select(AuditEvent)
            .where(AuditEvent.actor_user_id == user.id)
            .order_by(AuditEvent.created_at.desc())
            .limit(200)
        )
        .scalars()
        .all()
    )
    return {
        "user": {
            "id": user.id,
            "email": user.email,
            "email_verified": user.email_verified,
            "mfa_enabled": user.mfa_enabled,
            "created_at": user.created_at.isoformat(),
        },
        "memberships": [{"org_id": m.org_id, "role": m.role} for m in memberships],
        "audit_events": [
            {
                "id": e.id,
                "action": e.action,
                "resource_type": e.resource_type,
                "created_at": e.created_at.isoformat(),
                "metadata": json.loads(e.metadata_json),
            }
            for e in events
        ],
    }


@router.delete("/me")
def gdpr_delete_me(
    response: Response,
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    if not auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="User session required."
        )
    user = db.get(User, auth.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    # Prevent leaving an organization with other members without an owner.
    memberships = (
        db.execute(select(Membership).where(Membership.user_id == user.id)).scalars().all()
    )
    for m in memberships:
        if m.role == OrgRole.OWNER.value:
            other_members = (
                db.execute(
                    select(Membership).where(
                        Membership.org_id == m.org_id, Membership.user_id != user.id
                    )
                )
                .scalars()
                .all()
            )
            other_owners = [om for om in other_members if om.role == OrgRole.OWNER.value]
            if other_members and not other_owners:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Transfer organization ownership before deleting your account.",
                )

    db.execute(delete(SessionToken).where(SessionToken.user_id == user.id))
    db.execute(delete(EmailToken).where(EmailToken.user_id == user.id))
    db.delete(user)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "deleted"}
