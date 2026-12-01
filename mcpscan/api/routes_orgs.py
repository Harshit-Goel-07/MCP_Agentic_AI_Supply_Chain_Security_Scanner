"""Organization, RBAC membership, hash-only API credentials, audit log, and retention routes."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from mcpscan.api.deps import (
    AuthContext,
    get_db,
    record_audit_event,
    require_auth,
    require_role,
)
from mcpscan.auth import generate_opaque_token, hash_token
from mcpscan.db.models import (
    ApiCredential,
    AuditEvent,
    Membership,
    Organization,
    OrgRole,
    ScanJob,
    User,
)

router = APIRouter(prefix="/api/v1/orgs", tags=["organizations"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base[:48]}-{generate_opaque_token()[:6].lower()}"


class CreateOrgRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class AddMemberRequest(BaseModel):
    email: EmailStr
    role: OrgRole = OrgRole.ANALYST


class CreateCredentialRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    role: OrgRole = OrgRole.ANALYST
    expires_in_days: int | None = Field(default=90, ge=1, le=365)


@router.get("/mine")
def list_my_orgs(
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if not auth.user_id:
        org = db.get(Organization, auth.org_id)
        return {
            "items": [
                {
                    "org_id": auth.org_id,
                    "name": org.name if org else auth.org_id,
                    "role": auth.role.value,
                }
            ]
        }
    rows = db.execute(
        select(Membership, Organization)
        .join(Organization, Membership.org_id == Organization.id)
        .where(Membership.user_id == auth.user_id)
    ).all()
    return {
        "items": [
            {"org_id": org.id, "name": org.name, "slug": org.slug, "role": m.role}
            for m, org in rows
        ]
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_org(
    payload: CreateOrgRequest,
    auth: Annotated[AuthContext, Depends(require_auth)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    if not auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="User session required."
        )
    org = Organization(name=payload.name.strip(), slug=_slugify(payload.name))
    db.add(org)
    db.flush()
    db.add(Membership(user_id=auth.user_id, org_id=org.id, role=OrgRole.OWNER.value))
    record_audit_event(
        db,
        org_id=org.id,
        action="org.created",
        resource_type="organization",
        resource_id=org.id,
        actor_user_id=auth.user_id,
    )
    return {"org_id": org.id, "name": org.name, "slug": org.slug}


@router.get("/current/members")
def list_members(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    total = db.execute(
        select(func.count()).select_from(Membership).where(Membership.org_id == auth.org_id)
    ).scalar_one()
    rows = db.execute(
        select(Membership, User)
        .join(User, Membership.user_id == User.id)
        .where(Membership.org_id == auth.org_id)
        .order_by(Membership.created_at.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    return {
        "items": [{"user_id": u.id, "email": u.email, "role": m.role} for m, u in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.post("/current/members", status_code=status.HTTP_201_CREATED)
def add_member(
    payload: AddMemberRequest,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    if payload.role == OrgRole.OWNER and auth.role != OrgRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Only owners can assign owner role."
        )

    user = db.execute(
        select(User).where(User.email == payload.email.lower().strip())
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    existing = db.execute(
        select(Membership).where(Membership.user_id == user.id, Membership.org_id == auth.org_id)
    ).scalar_one_or_none()
    if existing is not None:
        existing.role = payload.role.value
    else:
        db.add(Membership(user_id=user.id, org_id=auth.org_id, role=payload.role.value))

    record_audit_event(
        db,
        org_id=auth.org_id,
        action="org.member_updated",
        resource_type="membership",
        resource_id=user.id,
        actor_user_id=auth.user_id,
        metadata={"role": payload.role.value},
    )
    return {"user_id": user.id, "org_id": auth.org_id, "role": payload.role.value}


@router.post("/current/credentials", status_code=status.HTTP_201_CREATED)
def create_credential(
    payload: CreateCredentialRequest,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if payload.role.rank > auth.role.rank:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot create credential with higher privilege than your own role.",
        )

    raw_key = generate_opaque_token("mcps_live_")
    expires_at = (
        datetime.now(UTC) + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days is not None
        else None
    )
    cred = ApiCredential(
        org_id=auth.org_id,
        created_by_user_id=auth.user_id,
        name=payload.name.strip(),
        key_prefix=raw_key[:14],
        key_hash=hash_token(raw_key),
        role=payload.role.value,
        expires_at=expires_at,
    )
    db.add(cred)
    db.flush()
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="credential.created",
        resource_type="api_credential",
        resource_id=cred.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
        metadata={"key_prefix": cred.key_prefix, "role": cred.role},
    )
    return {
        "id": cred.id,
        "org_id": cred.org_id,
        "name": cred.name,
        "key_prefix": cred.key_prefix,
        "role": cred.role,
        "api_key": raw_key,  # Returned once; only SHA-256 hash is stored.
        "expires_at": expires_at.isoformat() if expires_at else None,
    }


@router.get("/current/credentials")
def list_credentials(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    total = db.execute(
        select(func.count()).select_from(ApiCredential).where(ApiCredential.org_id == auth.org_id)
    ).scalar_one()
    creds = (
        db.execute(
            select(ApiCredential)
            .where(ApiCredential.org_id == auth.org_id)
            .order_by(ApiCredential.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "id": c.id,
                "name": c.name,
                "key_prefix": c.key_prefix,
                "role": c.role,
                "revoked_at": c.revoked_at.isoformat() if c.revoked_at else None,
                "last_used_at": c.last_used_at.isoformat() if c.last_used_at else None,
                "created_at": c.created_at.isoformat(),
            }
            for c in creds
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.delete("/current/credentials/{credential_id}")
def revoke_credential(
    credential_id: str,
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    cred = db.execute(
        select(ApiCredential).where(
            ApiCredential.id == credential_id,
            ApiCredential.org_id == auth.org_id,
        )
    ).scalar_one_or_none()
    if cred is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found.")
    cred.revoked_at = datetime.now(UTC)
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="credential.revoked",
        resource_type="api_credential",
        resource_id=cred.id,
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
    )
    return {"status": "revoked"}


@router.get("/current/audit-events")
def list_audit_events(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    total = db.execute(
        select(func.count()).select_from(AuditEvent).where(AuditEvent.org_id == auth.org_id)
    ).scalar_one()
    events = (
        db.execute(
            select(AuditEvent)
            .where(AuditEvent.org_id == auth.org_id)
            .order_by(AuditEvent.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "id": e.id,
                "action": e.action,
                "resource_type": e.resource_type,
                "resource_id": e.resource_id,
                "actor_user_id": e.actor_user_id,
                "actor_api_key_id": e.actor_api_key_id,
                "metadata": json.loads(e.metadata_json),
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.post("/current/retention/purge")
def purge_expired_scans(
    auth: Annotated[AuthContext, Depends(require_role(OrgRole.ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, int]:
    org = db.get(Organization, auth.org_id)
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")
    cutoff = datetime.now(UTC) - timedelta(days=org.retention_days)
    res = db.execute(
        delete(ScanJob).where(ScanJob.org_id == auth.org_id, ScanJob.created_at < cutoff)
    )
    deleted_count = int(getattr(res, "rowcount", 0) or 0)
    record_audit_event(
        db,
        org_id=auth.org_id,
        action="retention.purged",
        resource_type="scan_job",
        actor_user_id=auth.user_id,
        actor_api_key_id=auth.api_key_id,
        metadata={"deleted_scans": deleted_count, "retention_days": org.retention_days},
    )
    return {"deleted_scans": deleted_count}
