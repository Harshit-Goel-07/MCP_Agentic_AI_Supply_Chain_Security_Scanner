"""Redis-backed rate limiting and organization daily scan quotas."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from redis import Redis
from redis.exceptions import RedisError


class RateLimitBackendError(Exception):
    """Raised when the Redis rate-limit backend is unavailable and fail-closed is enabled."""


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class RedisRateLimiter:
    """Fixed-window atomic Redis rate limiter and daily quota tracker."""

    def __init__(self, client: Redis, *, fail_closed: bool = True) -> None:
        self._client = client
        self._fail_closed = fail_closed

    def check_rate_limit(
        self,
        bucket_key: str,
        *,
        limit: int,
        window_seconds: int = 60,
    ) -> RateLimitResult:
        """Increment a Redis counter for ``bucket_key`` and check against ``limit``."""
        now_epoch = int(datetime.now(UTC).timestamp())
        window_id = now_epoch // window_seconds
        redis_key = f"mcpscan:rl:{bucket_key}:{window_id}"
        retry_after = max(1, (window_id + 1) * window_seconds - now_epoch)

        try:
            pipe = self._client.pipeline()
            pipe.incr(redis_key)
            pipe.expire(redis_key, window_seconds + 5)
            count_raw, _ = pipe.execute()
            count = int(count_raw)
        except RedisError as exc:
            if self._fail_closed:
                raise RateLimitBackendError("Rate limit backend unavailable.") from exc
            return RateLimitResult(
                allowed=True, limit=limit, remaining=limit, retry_after_seconds=0
            )

        remaining = max(0, limit - count)
        return RateLimitResult(
            allowed=count <= limit,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after if count > limit else 0,
        )

    def check_and_increment_daily_quota(self, org_id: str, *, daily_limit: int) -> RateLimitResult:
        """Enforce per-organization daily scan quota in Redis."""
        day_str = datetime.now(UTC).strftime("%Y-%m-%d")
        redis_key = f"mcpscan:quota:{org_id}:{day_str}"
        now = datetime.now(UTC)
        seconds_left = max(
            1,
            86400 - (now.hour * 3600 + now.minute * 60 + now.second),
        )
        try:
            pipe = self._client.pipeline()
            pipe.incr(redis_key)
            pipe.expire(redis_key, 90_000)
            count_raw, _ = pipe.execute()
            count = int(count_raw)
        except RedisError as exc:
            if self._fail_closed:
                raise RateLimitBackendError("Quota backend unavailable.") from exc
            return RateLimitResult(
                allowed=True,
                limit=daily_limit,
                remaining=daily_limit,
                retry_after_seconds=0,
            )

        remaining = max(0, daily_limit - count)
        return RateLimitResult(
            allowed=count <= daily_limit,
            limit=daily_limit,
            remaining=remaining,
            retry_after_seconds=seconds_left if count > daily_limit else 0,
        )
