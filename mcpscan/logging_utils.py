"""Structured, redacted logging utilities for MCPScan."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(api[_-]?key|authorization|bearer|token|secret|password|passwd|credential|private[_-]?key|env)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)


def redact_value(value: Any, *, max_len: int = 256) -> Any:
    """Recursively redact sensitive keys/tokens and bound string lengths for safe logging."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _SENSITIVE_KEY_RE.search(key_str):
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = redact_value(v, max_len=max_len)
        return out
    if isinstance(value, list):
        return [redact_value(item, max_len=max_len) for item in value[:20]]
    if isinstance(value, str):
        sanitized = _BEARER_RE.sub(r"\1[REDACTED]", value)
        if len(sanitized) > max_len:
            return sanitized[:max_len] + "...[TRUNCATED]"
        return sanitized
    return value


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON with sensitive fields redacted."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_value(record.getMessage(), max_len=512),
        }
        extra = getattr(record, "structured_extra", None)
        if isinstance(extra, dict):
            payload["extra"] = redact_value(extra)
        if record.exc_info and record.exc_info[0] is not None:
            payload["error_type"] = record.exc_info[0].__name__
        return json.dumps(payload, default=str)


def get_logger(name: str) -> logging.Logger:
    """Return a logger configured with the structured redacted JSON formatter."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(StructuredJsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger
