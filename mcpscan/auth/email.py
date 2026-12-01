"""Email delivery abstraction for verification and password-reset flows."""

from __future__ import annotations

import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage as MIMEEmailMessage
from typing import Protocol

import httpx

from mcpscan.config import Settings
from mcpscan.logging_utils import get_logger

_logger = get_logger("mcpscan.auth.email")


@dataclass
class EmailMessage:
    to: str
    subject: str
    body_text: str
    token: str = ""


class EmailSender(Protocol):
    def send(self, message: EmailMessage) -> None: ...


class NullEmailSender:
    """No-op email sender for local/test use only (never allowed in production)."""

    def send(self, message: EmailMessage) -> None:
        return None


@dataclass
class OutboxEmailSender:
    """In-memory outbox sender for integration tests."""

    outbox: list[EmailMessage] = field(default_factory=list)

    def send(self, message: EmailMessage) -> None:
        self.outbox.append(message)


def _format_body(message: EmailMessage) -> str:
    if not message.token:
        return message.body_text
    return f"{message.body_text}\n\nToken: {message.token}\n"


@dataclass
class SMTPEmailSender:
    """Production SMTP email sender with TLS/SSL and credential authentication."""

    host: str
    port: int
    from_addr: str
    username: str | None = None
    password: str | None = None
    use_tls: bool = True
    use_ssl: bool = False
    timeout_seconds: float = 10.0

    def send(self, message: EmailMessage) -> None:
        mime = MIMEEmailMessage()
        mime["From"] = self.from_addr
        mime["To"] = message.to
        mime["Subject"] = message.subject
        mime.set_content(_format_body(message))

        tls_context = ssl.create_default_context()
        if self.use_ssl:
            with smtplib.SMTP_SSL(
                self.host,
                self.port,
                timeout=self.timeout_seconds,
                context=tls_context,
            ) as client:
                if self.username and self.password:
                    client.login(self.username, self.password)
                client.send_message(mime)
        else:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout_seconds) as client:
                if self.use_tls:
                    client.starttls(context=tls_context)
                if self.username and self.password:
                    client.login(self.username, self.password)
                client.send_message(mime)

        _logger.info(
            "Transactional email dispatched via SMTP",
            extra={"structured_extra": {"provider": "smtp", "subject": message.subject}},
        )


@dataclass
class HTTPTransactionalEmailSender:
    """Production HTTP transactional email sender (e.g., Resend/Postmark/relay)."""

    endpoint: str
    api_key: str
    from_addr: str
    timeout_seconds: float = 10.0

    def send(self, message: EmailMessage) -> None:
        payload = {
            "from": self.from_addr,
            "to": message.to,
            "subject": message.subject,
            "text": _format_body(message),
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        with httpx.Client(timeout=self.timeout_seconds) as client:
            response = client.post(self.endpoint, json=payload, headers=headers)
            response.raise_for_status()

        _logger.info(
            "Transactional email dispatched via HTTP",
            extra={"structured_extra": {"provider": "http", "subject": message.subject}},
        )


def build_email_sender(settings: Settings) -> EmailSender:
    """Construct the configured EmailSender, failing fast if production lacks one."""
    if settings.email_provider == "smtp":
        if not settings.smtp_host or not settings.email_from:
            raise ValueError("MCPSCAN_SMTP_HOST and MCPSCAN_EMAIL_FROM are required for SMTP.")
        return SMTPEmailSender(
            host=settings.smtp_host,
            port=settings.smtp_port,
            from_addr=settings.email_from,
            username=settings.smtp_username,
            password=settings.smtp_password,
            use_tls=settings.smtp_use_tls,
            use_ssl=settings.smtp_use_ssl,
            timeout_seconds=settings.smtp_timeout_seconds,
        )
    if settings.email_provider == "http":
        if not settings.email_http_endpoint or not settings.email_http_api_key or not settings.email_from:
            raise ValueError(
                "MCPSCAN_EMAIL_HTTP_ENDPOINT, MCPSCAN_EMAIL_HTTP_API_KEY, and MCPSCAN_EMAIL_FROM are required."
            )
        return HTTPTransactionalEmailSender(
            endpoint=settings.email_http_endpoint,
            api_key=settings.email_http_api_key,
            from_addr=settings.email_from,
            timeout_seconds=settings.email_http_timeout_seconds,
        )
    if settings.environment == "production":
        raise ValueError(
            "NullEmailSender is forbidden in production; configure MCPSCAN_EMAIL_PROVIDER=smtp or http."
        )
    return NullEmailSender()
