"""Audited password hashing (Argon2id via pwdlib), token hashing, and TOTP MFA."""

from __future__ import annotations

import hashlib
import hmac
import secrets

import pyotp
from pwdlib import PasswordHash

_PASSWORD_HASH = PasswordHash.recommended()


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASH.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    return _PASSWORD_HASH.verify(password, password_hash)


def generate_opaque_token(prefix: str = "") -> str:
    """Generate a high-entropy URL-safe opaque token."""
    raw = secrets.token_urlsafe(32)
    return f"{prefix}{raw}" if prefix else raw


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of an opaque token for DB storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def verify_token_hash(raw_token: str, expected_hash: str) -> bool:
    """Constant-time comparison of a raw token against a stored SHA-256 hex digest."""
    computed = hash_token(raw_token)
    return hmac.compare_digest(computed, expected_hash)


def generate_mfa_secret() -> str:
    """Generate a base32 TOTP secret."""
    return pyotp.random_base32()


def get_mfa_provisioning_uri(secret: str, email: str) -> str:
    """Build an otpauth:// URI for authenticator apps."""
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="MCPScan")


def verify_mfa_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code with a 1-step clock-skew window."""
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit():
        return False
    return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=1))
