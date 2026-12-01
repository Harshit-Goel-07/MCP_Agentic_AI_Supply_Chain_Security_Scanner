"""ASGI middleware for request body size limits, request IDs, and security headers."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from mcpscan.metrics import MetricsRegistry

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class BodyTooLargeError(Exception):
    """Raised when an incoming HTTP request body exceeds the configured byte limit."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        super().__init__(f"Request body exceeds maximum allowed size of {max_bytes} bytes.")


async def _send_json_error(send: Send, status_code: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"x-content-type-options", b"nosniff"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class BodySizeLimitMiddleware:
    """Pure ASGI middleware enforcing max body size for both Content-Length and chunked bodies.

    Preserves the exact ``http.request`` stream for downstream FastAPI parsing.
    """

    def __init__(self, app: ASGIApp, max_body_bytes: int = 1_048_576) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Fast-reject oversized Content-Length before reading any body bytes.
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                try:
                    content_length = int(value.decode("ascii"))
                except ValueError:
                    await _send_json_error(send, 400, "Invalid Content-Length header.")
                    return
                if content_length < 0:
                    await _send_json_error(send, 400, "Invalid Content-Length header.")
                    return
                if content_length > self.max_body_bytes:
                    await _send_json_error(
                        send,
                        413,
                        f"Request body exceeds maximum allowed size of {self.max_body_bytes} bytes.",
                    )
                    return

        total_bytes = 0
        response_started = False
        body_too_large: BodyTooLargeError | None = None

        async def limited_receive() -> Message:
            nonlocal total_bytes, body_too_large
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                total_bytes += len(chunk)
                if total_bytes > self.max_body_bytes:
                    body_too_large = BodyTooLargeError(self.max_body_bytes)
                    raise body_too_large
            return message

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            if body_too_large is not None:
                # Downstream FastAPI may catch exceptions from request.body() and emit 400;
                # enforce 413 whenever the byte limit was exceeded.
                if message["type"] == "http.response.start" and not response_started:
                    response_started = True
                    await _send_json_error(send, 413, str(body_too_large))
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except BodyTooLargeError as exc:
            if not response_started:
                await _send_json_error(send, 413, str(exc))


class SecurityHeadersMiddleware:
    """Attach X-Request-ID, baseline security headers, and record request metrics."""

    def __init__(self, app: ASGIApp, metrics: MetricsRegistry | None = None) -> None:
        self.app = app
        self.metrics = metrics

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        t0 = time.perf_counter()
        request_id = str(uuid.uuid4())
        scope.setdefault("state", {})["request_id"] = request_id
        path = str(scope.get("path", ""))
        method = str(scope.get("method", "GET"))
        status_code = 500

        async def send_with_headers(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("ascii")))
                headers.append((b"x-content-type-options", b"nosniff"))
                headers.append((b"x-frame-options", b"DENY"))
                headers.append((b"referrer-policy", b"strict-origin-when-cross-origin"))
                headers.append((b"permissions-policy", b"geolocation=(), microphone=(), camera=()"))
                headers.append(
                    (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
                )
                if path.startswith("/api/"):
                    headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        finally:
            if self.metrics is not None:
                self.metrics.observe_request(method, path, status_code, time.perf_counter() - t0)
