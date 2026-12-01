"""Phase 11 tests: production Redis validation, SMTP/HTTP email delivery, and fail-fast config."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest
from mcpscan.api.app import create_app
from mcpscan.auth.email import (
    EmailMessage,
    HTTPTransactionalEmailSender,
    NullEmailSender,
    SMTPEmailSender,
    build_email_sender,
)
from mcpscan.config import Settings
from pydantic import ValidationError


def _prod_base_kwargs() -> dict[str, object]:
    return {
        "environment": "production",
        "database_url": "postgresql+psycopg://mcpscan:pass@postgres:5432/mcpscan",
        "redis_url": "redis://:strong_redis_pw@redis:6379/0",
        "cookie_secure": True,
        "email_provider": "smtp",
        "email_from": "noreply@mcpscan.example",
        "smtp_host": "smtp.mcpscan.example",
        "smtp_port": 587,
        "smtp_username": "mailer",
        "smtp_password": "smtp-secret-password",
        "trusted_hosts": ["mcpscan.example"],
    }


def test_redis_auth_validation_fails_fast_when_missing_password() -> None:
    with pytest.raises(ValidationError, match="password"):
        Settings(require_redis_auth=True, redis_url="redis://redis:6379/0")

    with pytest.raises(ValidationError, match="MCPSCAN_REDIS_URL must be configured"):
        Settings(require_redis_auth=True, redis_url=None)

    with pytest.raises(ValidationError, match="valid redis:// or rediss:// URL"):
        Settings(redis_url="http://redis:6379/0")

    ok = Settings(require_redis_auth=True, redis_url="rediss://:secret123@redis.internal:6380/0")
    assert ok.redis_url == "rediss://:secret123@redis.internal:6380/0"


def test_production_settings_reject_null_email_and_insecure_flags() -> None:
    base = _prod_base_kwargs()
    assert Settings(**base).environment == "production"  # type: ignore[arg-type]

    for bad_override in [
        {"email_provider": "null"},
        {"cookie_secure": False},
        {"dev_return_email_tokens": True},
        {"allow_unauthenticated_api": True},
        {"redis_url": "redis://redis:6379/0"},
        {"smtp_password": None},
        {"trusted_hosts": ["*"]},
        {"trusted_hosts": []},
    ]:
        kwargs = {**base, **bad_override}
        with pytest.raises(ValidationError):
            Settings(**kwargs)  # type: ignore[arg-type]


def test_smtp_email_sender_sends_starttls_and_token() -> None:
    sender = SMTPEmailSender(
        host="smtp.example.com",
        port=587,
        from_addr="security@example.com",
        username="smtp-user",
        password="smtp-password",
        use_tls=True,
    )
    smtp_instance = MagicMock()
    smtp_cm = MagicMock()
    smtp_cm.__enter__.return_value = smtp_instance
    smtp_cm.__exit__.return_value = False

    with patch("smtplib.SMTP", return_value=smtp_cm) as mock_smtp:
        sender.send(
            EmailMessage(
                to="alice@example.com",
                subject="Verify your MCPScan account",
                body_text="Please verify.",
                token="verify-tok-123",
            )
        )

    mock_smtp.assert_called_once_with("smtp.example.com", 587, timeout=10.0)
    smtp_instance.starttls.assert_called_once()
    smtp_instance.login.assert_called_once_with("smtp-user", "smtp-password")
    smtp_instance.send_message.assert_called_once()
    sent_msg = smtp_instance.send_message.call_args.args[0]
    assert sent_msg["To"] == "alice@example.com"
    assert sent_msg["From"] == "security@example.com"
    assert "verify-tok-123" in sent_msg.get_content()


def test_http_transactional_email_sender_posts_bearer_payload() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(202, json={"id": "msg_1"})

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client(transport=transport)

    sender = HTTPTransactionalEmailSender(
        endpoint="https://mail.example.com/v1/send",
        api_key="ep_test_key",
        from_addr="noreply@example.com",
    )
    with patch("httpx.Client", return_value=real_client):
        sender.send(
            EmailMessage(
                to="bob@example.com",
                subject="MCPScan password reset",
                body_text="Reset your password.",
                token="reset-tok-456",
            )
        )

    assert len(captured) == 1
    req = captured[0]
    assert req.headers["Authorization"] == "Bearer ep_test_key"
    body = req.content.decode("utf-8")
    assert "bob@example.com" in body
    assert "reset-tok-456" in body


def test_build_email_sender_and_create_app_reject_null_in_prod() -> None:
    prod_settings = Settings(**_prod_base_kwargs())  # type: ignore[arg-type]
    built = build_email_sender(prod_settings)
    assert isinstance(built, SMTPEmailSender)

    unvalidated = Settings.model_construct(environment="production", email_provider="null")
    with pytest.raises(ValueError, match="NullEmailSender"):
        build_email_sender(unvalidated)

    with pytest.raises(ValueError, match="NullEmailSender"):
        create_app(unvalidated, email_sender=NullEmailSender())


def test_compose_prod_redis_url_includes_password() -> None:
    compose_path = Path(__file__).resolve().parent.parent / "deploy" / "docker-compose.prod.yml"
    content = compose_path.read_text(encoding="utf-8")
    assert "redis://:${REDIS_PASSWORD:?Set REDIS_PASSWORD}@redis:6379/0" in content
    assert "redis://redis:6379/0" not in content
