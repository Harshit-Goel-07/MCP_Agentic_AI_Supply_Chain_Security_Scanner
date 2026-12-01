"""Runtime configuration for MCPScan.

Configuration is layered: defaults < ``mcpscan.toml`` (if present) < environment variables
(prefixed ``MCPSCAN_``) < explicit CLI flags. All settings are validated by pydantic.
"""

from __future__ import annotations

from enum import StrEnum
from functools import total_ordering
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


@total_ordering
class Severity(StrEnum):
    """Ordered finding severities. Use :meth:`rank` for comparisons."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank == other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __hash__(self) -> int:
        return hash(self.value)


class LLMProvider(StrEnum):
    NONE = "none"
    OLLAMA = "ollama"
    CLAUDE = "claude"
    OPENAI = "openai"


class Settings(BaseSettings):
    """Global scanner settings."""

    model_config = SettingsConfigDict(
        env_prefix="MCPSCAN_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    # Analysis behaviour
    enable_semantic: bool = Field(
        default=False,
        description="Enable TF-IDF/embedding semantic analysis (requires the 'semantic' extra).",
    )
    enable_dynamic: bool = Field(
        default=False,
        description="Enable Docker sandbox behavioural (ATPA) analysis.",
    )
    max_flow_hops: int = Field(default=4, ge=1, le=8)

    # LLM judge (optional, off by default for determinism/offline use)
    llm_provider: LLMProvider = LLMProvider.NONE
    llm_model: str = "qwen2.5-coder"
    llm_endpoint: str = "http://localhost:11434"
    llm_api_key: str | None = None
    llm_cache_dir: Path = Path(".mcpscan-cache")
    allow_remote_llm: bool = Field(
        default=False,
        description="Explicitly allow outbound LLM judge calls when an LLM provider is configured.",
    )

    # API hardening & limits
    api_key: str | None = Field(
        default=None,
        description="API key required for /api/v1/* endpoints. Fail-closed (503) if unset.",
    )
    allow_unauthenticated_api: bool = Field(
        default=False,
        description="Allow unauthenticated API access (for local development only).",
    )
    api_max_body_bytes: int = Field(default=1_048_576, ge=1024, le=52_428_800)
    api_max_servers: int = Field(default=50, ge=1, le=500)
    api_max_tools_per_server: int = Field(default=100, ge=1, le=1000)
    api_max_total_tools: int = Field(default=500, ge=1, le=5000)
    api_max_description_length: int = Field(default=16_384, ge=64, le=262_144)
    api_max_json_depth: int = Field(default=20, ge=2, le=64)
    api_max_schema_nodes: int = Field(default=500, ge=10, le=10_000)
    api_scan_timeout_seconds: float = Field(default=30.0, ge=1.0, le=300.0)

    # Reporting
    fail_on: Severity = Severity.HIGH

    # Persistence (optional)
    neo4j_uri: str | None = None
    neo4j_user: str = "neo4j"
    neo4j_password: str | None = None

    # SaaS Database, Auth & Rate Limiting (Phase 02)
    database_url: str | None = Field(
        default=None,
        description="SQLAlchemy database URL (e.g. postgresql+psycopg://... or sqlite:///...).",
    )
    redis_url: str | None = Field(
        default=None,
        description="Redis URL for rate limiting and organization quotas.",
    )
    cookie_secure: bool = Field(
        default=True,
        description="Set Secure flag on session cookies (must be True in HTTPS production).",
    )
    session_ttl_hours: int = Field(default=24, ge=1, le=720)
    email_token_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    rate_limit_auth_per_minute: int = Field(default=20, ge=1, le=1000)
    rate_limit_api_per_minute: int = Field(default=120, ge=1, le=10_000)
    rate_limit_fail_closed: bool = Field(
        default=True,
        description="Fail closed (503) if Redis is configured/required and unavailable.",
    )
    default_org_daily_scan_quota: int = Field(default=200, ge=1, le=100_000)
    default_org_retention_days: int = Field(default=90, ge=1, le=3650)
    dev_return_email_tokens: bool = Field(
        default=False,
        description="Return email verification/reset tokens in API responses (local dev/E2E only).",
    )

    # Async Job Queue & Worker (Phase 03)
    job_timeout_seconds: float = Field(default=30.0, ge=1.0, le=300.0)
    job_max_attempts: int = Field(default=3, ge=1, le=10)
    job_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    max_concurrent_jobs_per_org: int = Field(default=3, ge=1, le=100)

    # Deployment & Network Security (Phase 06 / 11)
    environment: Literal["development", "test", "staging", "production"] = Field(
        default="development",
        description="Runtime environment. 'production' enforces fail-fast Redis auth, TLS cookies, and real email delivery.",
    )
    require_redis_auth: bool = Field(
        default=False,
        description="Require an explicit password in MCPSCAN_REDIS_URL (automatically enforced in production).",
    )
    email_provider: Literal["null", "smtp", "http"] = Field(
        default="null",
        description="Email delivery backend ('null' is forbidden in production).",
    )
    email_from: str | None = Field(
        default=None,
        description="Sender email address for verification and password-reset emails.",
    )
    smtp_host: str | None = Field(default=None, description="SMTP server hostname.")
    smtp_port: int = Field(default=587, ge=1, le=65535, description="SMTP server port.")
    smtp_username: str | None = Field(default=None, description="SMTP authentication username.")
    smtp_password: str | None = Field(default=None, description="SMTP authentication password.")
    smtp_use_tls: bool = Field(default=True, description="Use STARTTLS for SMTP connections.")
    smtp_use_ssl: bool = Field(default=False, description="Use implicit TLS (SMTPS) for SMTP connections.")
    smtp_timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    email_http_endpoint: str | None = Field(
        default=None,
        description="HTTPS endpoint for transactional email delivery.",
    )
    email_http_api_key: str | None = Field(
        default=None,
        description="Bearer API key for transactional email HTTP provider.",
    )
    email_http_timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    notification_secret_key: str | None = Field(
        default=None,
        description="32+ char secret key for encrypting notification channel secrets at rest.",
    )
    allow_private_webhooks: bool = Field(
        default=False,
        description="Allow private/loopback webhook destinations (for local dev/testing only).",
    )

    cors_allowed_origins: list[str] = Field(
        default_factory=list,
        description="Explicitly allowed CORS origins (empty = deny cross-origin browser requests).",
    )
    trusted_hosts: list[str] = Field(
        default_factory=lambda: ["*"],
        description="Allowed Host header values for TrustedHostMiddleware.",
    )

    # Optional Dynamic Worker Plane (Phase 07 - MUST stay disabled by default)
    enable_dynamic_worker_plane: bool = Field(
        default=False,
        description="Disabled by default; requires isolated microVM/sandbox & pen-test sign-off.",
    )
    # Optional Customer MCP Security Gateway (Phase 14/16 - gated off for general customers until beta sign-off)
    enable_security_gateway: bool = Field(
        default=False,
        description="Disabled by default for general customers until protocol & enforcement release gates pass.",
    )

    @model_validator(mode="after")
    def validate_production_and_redis_settings(self) -> Settings:
        is_prod = self.environment == "production"

        if self.redis_url is not None:
            parsed = urlsplit(self.redis_url)
            if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname:
                raise ValueError(
                    "MCPSCAN_REDIS_URL must be a valid redis:// or rediss:// URL with a hostname."
                )
            if (is_prod or self.require_redis_auth) and not parsed.password:
                raise ValueError(
                    "Redis authentication is required: MCPSCAN_REDIS_URL must include a password."
                )
        elif is_prod or self.require_redis_auth:
            raise ValueError(
                "MCPSCAN_REDIS_URL must be configured when Redis authentication or production mode is enabled."
            )

        if self.email_provider == "smtp":
            if not self.smtp_host or not self.email_from:
                raise ValueError(
                    "MCPSCAN_SMTP_HOST and MCPSCAN_EMAIL_FROM are required when email_provider='smtp'."
                )
            if self.smtp_use_ssl and self.smtp_use_tls:
                raise ValueError("smtp_use_ssl and smtp_use_tls cannot both be True.")
            if is_prod and (not self.smtp_username or not self.smtp_password):
                raise ValueError(
                    "MCPSCAN_SMTP_USERNAME and MCPSCAN_SMTP_PASSWORD are required in production."
                )
        elif self.email_provider == "http":
            if not self.email_http_endpoint or not self.email_http_api_key or not self.email_from:
                raise ValueError(
                    "MCPSCAN_EMAIL_HTTP_ENDPOINT, MCPSCAN_EMAIL_HTTP_API_KEY, and MCPSCAN_EMAIL_FROM "
                    "are required when email_provider='http'."
                )
            parsed_ep = urlsplit(self.email_http_endpoint)
            allowed_schemes = {"https"} if is_prod else {"http", "https"}
            if parsed_ep.scheme not in allowed_schemes or not parsed_ep.hostname:
                raise ValueError(
                    "MCPSCAN_EMAIL_HTTP_ENDPOINT must be a valid HTTPS URL (HTTP allowed only outside production)."
                )

        if is_prod:
            if not self.database_url:
                raise ValueError("MCPSCAN_DATABASE_URL is required in production.")
            if not self.cookie_secure:
                raise ValueError("MCPSCAN_COOKIE_SECURE must be True in production.")
            if self.dev_return_email_tokens:
                raise ValueError("MCPSCAN_DEV_RETURN_EMAIL_TOKENS must be False in production.")
            if self.allow_unauthenticated_api:
                raise ValueError("MCPSCAN_ALLOW_UNAUTHENTICATED_API must be False in production.")
            if not self.trusted_hosts or "*" in self.trusted_hosts:
                raise ValueError(
                    "MCPSCAN_TRUSTED_HOSTS must explicitly list allowed hostnames in production "
                    "(wildcard '*' is forbidden)."
                )
            if self.email_provider == "null":
                raise ValueError(
                    "NullEmailSender is forbidden in production; configure MCPSCAN_EMAIL_PROVIDER=smtp or http."
                )

        return self

    def semantic_available(self) -> bool:
        return self.enable_semantic


def load_settings(**overrides: object) -> Settings:
    """Load settings, applying explicit overrides (typically from the CLI)."""

    return Settings(**overrides)  # type: ignore[arg-type]
