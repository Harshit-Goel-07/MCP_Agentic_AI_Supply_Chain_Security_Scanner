"""Encrypted notification secrets, HMAC-signed webhooks, Slack/Email delivery, and retry/DLQ worker."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from redis import Redis
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from mcpscan.auth.email import EmailMessage, EmailSender, NullEmailSender, build_email_sender
from mcpscan.config import Settings
from mcpscan.connector.url_guard import validate_and_resolve_url
from mcpscan.db.models import (
    AlertHistory,
    NotificationChannel,
    NotificationDelivery,
    OrganizationNotificationPreference,
    SecurityAlert,
)
from mcpscan.logging_utils import get_logger

_logger = get_logger("mcpscan.notifications")

NOTIF_QUEUE_KEY = "mcpscan:notifications:queue"
NOTIF_DLQ_KEY = "mcpscan:notifications:dlq"
_EPHEMERAL_DEV_KEY = secrets.token_bytes(32)
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _derive_encryption_key(settings: Settings | None) -> bytes:
    raw_key = settings.notification_secret_key if settings else None
    if raw_key and len(raw_key) >= 16:
        return hashlib.sha256(raw_key.encode("utf-8")).digest()
    if settings and settings.environment == "production":
        raise ValueError("MCPSCAN_NOTIFICATION_SECRET_KEY (16+ chars) is required in production.")
    return _EPHEMERAL_DEV_KEY


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_channel_secret(plaintext_json: str, settings: Settings | None = None) -> str:
    """Encrypt channel secret JSON using authenticated HMAC-SHA256 stream encryption."""
    key = _derive_encryption_key(settings)
    enc_key = hashlib.sha256(b"enc:" + key).digest()
    mac_key = hashlib.sha256(b"mac:" + key).digest()
    nonce = secrets.token_bytes(16)
    pt = plaintext_json.encode("utf-8")
    ks = _keystream(enc_key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks, strict=True))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")


def decrypt_channel_secret(token: str | None, settings: Settings | None = None) -> str:
    """Decrypt and verify MAC of a stored channel secret."""
    if not token:
        return "{}"
    key = _derive_encryption_key(settings)
    enc_key = hashlib.sha256(b"enc:" + key).digest()
    mac_key = hashlib.sha256(b"mac:" + key).digest()
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    if len(raw) < 48:
        raise ValueError("Invalid encrypted secret payload.")
    nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
    expected_tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Secret authentication tag verification failed.")
    ks = _keystream(enc_key, nonce, len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks, strict=True))
    return pt.decode("utf-8")


def mask_url_or_secret(val: str | None) -> str:
    if not val:
        return ""
    if "://" in val:
        parts = urlsplit(val)
        return f"{parts.scheme}://{parts.hostname or '...'}/***"
    if len(val) <= 6:
        return "***"
    return f"{val[:3]}***{val[-2:]}"


def sign_webhook_payload(
    secret: str,
    payload_bytes: bytes,
    *,
    timestamp: int | None = None,
) -> tuple[str, str]:
    """Compute timestamped HMAC-SHA256 signature header (`t=<ts>,v1=<hex>`)."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    signed = f"{ts}.".encode("ascii") + payload_bytes
    sig = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return str(ts), f"t={ts},v1={sig}"


def verify_webhook_signature(
    secret: str,
    timestamp_header: str,
    signature_header: str,
    payload_bytes: bytes,
    *,
    max_age_seconds: int = 300,
    now: int | None = None,
) -> bool:
    """Verify webhook HMAC signature and replay-protection timestamp window."""
    try:
        ts = int(timestamp_header.strip())
    except ValueError:
        return False
    current = int(time.time()) if now is None else int(now)
    if abs(current - ts) > max_age_seconds:
        return False
    parts = dict(item.split("=", 1) for item in signature_header.split(",") if "=" in item)
    if parts.get("t") != str(ts) or "v1" not in parts:
        return False
    _, expected_header = sign_webhook_payload(secret, payload_bytes, timestamp=ts)
    expected_v1 = expected_header.split("v1=", 1)[1]
    return hmac.compare_digest(parts["v1"], expected_v1)


class RedisNotificationQueue:
    """Redis-backed FIFO queue + DLQ for alert notification deliveries."""

    def __init__(self, client: Redis) -> None:
        self._client = client

    def enqueue(self, delivery_id: str) -> None:
        self._client.lpush(NOTIF_QUEUE_KEY, delivery_id)

    def pop(self, timeout: int = 0) -> str | None:
        if timeout <= 0:
            raw = self._client.rpop(NOTIF_QUEUE_KEY)
            return str(raw) if raw is not None else None
        item = self._client.brpop([NOTIF_QUEUE_KEY], timeout=timeout)
        if item is None:
            return None
        _, val = item
        return str(val)

    def send_to_dlq(self, delivery_id: str, reason: str) -> None:
        payload = json.dumps(
            {"delivery_id": delivery_id, "reason": reason[:512], "failed_at": datetime.now(UTC).isoformat()}
        )
        self._client.lpush(NOTIF_DLQ_KEY, payload)

    def dlq_length(self) -> int:
        return int(self._client.llen(NOTIF_DLQ_KEY))


def _severity_meets(actual: str, minimum: str) -> bool:
    return _SEVERITY_RANK.get(actual.lower(), 0) >= _SEVERITY_RANK.get(minimum.lower(), 3)


def enqueue_alert_notifications(
    db: Session,
    alert: SecurityAlert,
    *,
    queue: RedisNotificationQueue | None = None,
) -> list[NotificationDelivery]:
    """Queue notifications only when org explicitly opted in and channel rules match."""
    pref = db.get(OrganizationNotificationPreference, alert.org_id)
    if pref is None or not pref.notifications_enabled:
        return []
    if not _severity_meets(alert.severity, pref.min_severity):
        return []
    org_events: list[str] = json.loads(pref.notify_on_events_json or "[]")
    if org_events and alert.alert_type not in org_events:
        return []

    channels = (
        db.execute(
            select(NotificationChannel).where(
                NotificationChannel.org_id == alert.org_id,
                NotificationChannel.enabled.is_(True),
            )
        )
        .scalars()
        .all()
    )
    created: list[NotificationDelivery] = []
    for ch in channels:
        if not _severity_meets(alert.severity, ch.min_severity):
            continue
        ch_events: list[str] = json.loads(ch.event_types_json or "[]")
        if ch_events and alert.alert_type not in ch_events:
            continue
        delivery = NotificationDelivery(
            org_id=alert.org_id,
            alert_id=alert.id,
            channel_id=ch.id,
            channel_type=ch.channel_type,
            status="queued",
            attempt_count=0,
            max_attempts=3,
        )
        db.add(delivery)
        db.flush()
        if queue is not None:
            queue.enqueue(delivery.id)
        created.append(delivery)
    return created


def _validate_target_url(url: str, *, allow_private: bool) -> str:
    resolved = validate_and_resolve_url(url, allow_private_network=allow_private)
    return resolved.original_url


def deliver_notification(
    db: Session,
    delivery_id: str,
    *,
    settings: Settings | None = None,
    email_sender: EmailSender | None = None,
    queue: RedisNotificationQueue | None = None,
) -> NotificationDelivery | None:
    """Execute one notification delivery attempt with retries, HMAC signing, and DLQ."""
    delivery = db.get(NotificationDelivery, delivery_id)
    if delivery is None:
        return None
    channel = db.get(NotificationChannel, delivery.channel_id)
    alert = db.get(SecurityAlert, delivery.alert_id) if delivery.alert_id else None
    if channel is None or channel.org_id != delivery.org_id:
        delivery.status = "failed"
        delivery.error_message = "Channel missing or cross-tenant mismatch."
        db.flush()
        return delivery

    delivery.attempt_count += 1
    allow_private = bool(settings.allow_private_webhooks) if settings else False
    cfg = json.loads(channel.config_json or "{}")
    secret_data = json.loads(decrypt_channel_secret(channel.secret_ciphertext, settings))

    alert_payload: dict[str, Any] = {
        "alert_id": alert.id if alert else None,
        "alert_type": alert.alert_type if alert else "test",
        "severity": alert.severity if alert else "info",
        "status": alert.status if alert else "open",
        "title": alert.title if alert else f"Test notification for {channel.name}",
        "message": alert.message if alert else "MCPScan notification channel verification.",
        "source": alert.source if alert else "mcpscan",
        "occurrence_count": alert.occurrence_count if alert else 1,
        "created_at": alert.created_at.isoformat() if alert else datetime.now(UTC).isoformat(),
    }
    event_payload: dict[str, Any] = {
        "event": "mcpscan.security_alert",
        "delivery_id": delivery.id,
        "org_id": delivery.org_id,
        "alert": alert_payload,
    }

    try:
        if channel.channel_type == "email":
            sender = email_sender if email_sender is not None else (
                build_email_sender(settings) if settings is not None else NullEmailSender()
            )
            recipients = [str(r) for r in cfg.get("recipients", []) if str(r).strip()]
            if not recipients:
                raise ValueError("Email channel has no recipients configured.")
            subject = f"[MCPScan {str(alert_payload['severity']).upper()}] {alert_payload['title']}"
            body = (
                f"{alert_payload['message']}\n\n"
                f"Type: {alert_payload['alert_type']}\n"
                f"Source: {alert_payload['source']}\n"
            )
            for rcpt in recipients:
                sender.send(EmailMessage(to=rcpt, subject=subject, body_text=body))
            delivery.http_status = 200

        elif channel.channel_type == "slack":
            slack_url = str(secret_data.get("webhook_url") or "")
            safe_url = _validate_target_url(slack_url, allow_private=allow_private)
            slack_body = {
                "text": f"*[MCPScan {str(alert_payload['severity']).upper()}]* {alert_payload['title']}\n{alert_payload['message']}",
                "channel": cfg.get("channel") or None,
            }
            with httpx.Client(timeout=10.0, follow_redirects=False) as client:
                resp = client.post(safe_url, json=slack_body)
                delivery.http_status = resp.status_code
                resp.raise_for_status()

        elif channel.channel_type == "webhook":
            webhook_url = str(secret_data.get("webhook_url") or "")
            signing_secret = str(secret_data.get("signing_secret") or "")
            if not signing_secret:
                raise ValueError("Webhook channel missing signing_secret.")
            safe_url = _validate_target_url(webhook_url, allow_private=allow_private)
            body_bytes = json.dumps(event_payload, sort_keys=True).encode("utf-8")
            ts_str, sig_hdr = sign_webhook_payload(signing_secret, body_bytes)
            headers = {
                "Content-Type": "application/json",
                "X-MCPScan-Timestamp": ts_str,
                "X-MCPScan-Signature": sig_hdr,
                "X-MCPScan-Delivery-Id": delivery.id,
                "X-MCPScan-Event": str(alert_payload["alert_type"]),
            }
            with httpx.Client(timeout=10.0, follow_redirects=False) as client:
                resp = client.post(safe_url, content=body_bytes, headers=headers)
                delivery.http_status = resp.status_code
                resp.raise_for_status()
        else:
            raise ValueError(f"Unsupported channel_type '{channel.channel_type}'.")

        delivery.status = "delivered"
        delivery.error_message = None
        delivery.delivered_at = datetime.now(UTC)
        if alert is not None:
            db.add(
                AlertHistory(
                    org_id=delivery.org_id,
                    alert_id=alert.id,
                    action="notified",
                    from_status=alert.status,
                    to_status=alert.status,
                    actor_label=f"channel:{channel.name}",
                    note=f"Delivered via {channel.channel_type} (attempt {delivery.attempt_count}).",
                    metadata_json=json.dumps({"delivery_id": delivery.id, "channel_id": channel.id}),
                )
            )
        db.flush()
        return delivery

    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"[:500]
        delivery.error_message = err
        if delivery.attempt_count < delivery.max_attempts and queue is not None:
            delivery.status = "retrying"
            db.flush()
            queue.enqueue(delivery.id)
        else:
            delivery.status = "dlq" if queue is not None else "failed"
            db.flush()
            if queue is not None:
                queue.send_to_dlq(delivery.id, err)
        _logger.warning(
            "Notification delivery failed",
            extra={
                "structured_extra": {
                    "delivery_id": delivery.id,
                    "channel_type": delivery.channel_type,
                    "attempt": delivery.attempt_count,
                    "status": delivery.status,
                }
            },
        )
        return delivery


class NotificationWorker:
    """Consumes queued alert notification deliveries from Redis."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        queue: RedisNotificationQueue,
        *,
        settings: Settings | None = None,
        email_sender: EmailSender | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.queue = queue
        self.settings = settings
        self.email_sender = email_sender

    def process_one(self, *, timeout: int = 0) -> str | None:
        delivery_id = self.queue.pop(timeout=timeout)
        if not delivery_id:
            return None
        with self.session_factory() as db:
            res = deliver_notification(
                db,
                delivery_id,
                settings=self.settings,
                email_sender=self.email_sender,
                queue=self.queue,
            )
            db.commit()
            return res.status if res else "missing"


def main() -> None:  # pragma: no cover - CLI notification worker entrypoint
    from redis import Redis

    from mcpscan.auth.email import build_email_sender
    from mcpscan.db.session import create_db_engine, create_session_factory

    settings = Settings()
    if not settings.database_url or not settings.redis_url:
        raise SystemExit("MCPSCAN_DATABASE_URL and MCPSCAN_REDIS_URL must be set.")
    engine = create_db_engine(settings.database_url)
    factory = create_session_factory(engine)
    redis_client = Redis.from_url(settings.redis_url, decode_responses=True)
    email_sender = build_email_sender(settings)
    worker = NotificationWorker(
        factory,
        RedisNotificationQueue(redis_client),
        settings=settings,
        email_sender=email_sender,
    )
    _logger.info("Notification worker started")
    while True:
        worker.process_one(timeout=5)


if __name__ == "__main__":  # pragma: no cover
    main()
