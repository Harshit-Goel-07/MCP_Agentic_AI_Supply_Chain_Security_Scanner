"""Authentication, password hashing, MFA, and email verification utilities."""

from mcpscan.auth.email import EmailMessage, EmailSender, NullEmailSender, OutboxEmailSender
from mcpscan.auth.security import (
    generate_mfa_secret,
    generate_opaque_token,
    get_mfa_provisioning_uri,
    hash_password,
    hash_token,
    verify_mfa_code,
    verify_password,
    verify_token_hash,
)

__all__ = [
    "EmailMessage",
    "EmailSender",
    "NullEmailSender",
    "OutboxEmailSender",
    "generate_mfa_secret",
    "generate_opaque_token",
    "get_mfa_provisioning_uri",
    "hash_password",
    "hash_token",
    "verify_mfa_code",
    "verify_password",
    "verify_token_hash",
]
