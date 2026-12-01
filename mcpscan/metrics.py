"""Lightweight Prometheus-compatible observability metrics for MCPScan."""

from __future__ import annotations

import threading
from collections import defaultdict


class MetricsRegistry:
    """Thread-safe in-process Prometheus text-format metrics collector."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests_total: dict[tuple[str, str, int], int] = defaultdict(int)
        self._duration_sum: float = 0.0
        self._duration_count: int = 0

    def observe_request(
        self, method: str, path: str, status_code: int, duration_seconds: float
    ) -> None:
        with self._lock:
            self._requests_total[(method, path, status_code)] += 1
            self._duration_sum += max(0.0, duration_seconds)
            self._duration_count += 1

    def render_prometheus(self) -> str:
        lines = [
            "# HELP mcpscan_http_requests_total Total HTTP requests handled by MCPScan API.",
            "# TYPE mcpscan_http_requests_total counter",
        ]
        with self._lock:
            for (method, path, status), count in sorted(self._requests_total.items()):
                lines.append(
                    f'mcpscan_http_requests_total{{method="{method}",path="{path}",status="{status}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP mcpscan_http_request_duration_seconds_sum Total HTTP request duration in seconds.",
                    "# TYPE mcpscan_http_request_duration_seconds_sum counter",
                    f"mcpscan_http_request_duration_seconds_sum {self._duration_sum:.6f}",
                    "# HELP mcpscan_http_request_duration_seconds_count Total timed HTTP requests.",
                    "# TYPE mcpscan_http_request_duration_seconds_count counter",
                    f"mcpscan_http_request_duration_seconds_count {self._duration_count}",
                ]
            )
        return "\n".join(lines) + "\n"
