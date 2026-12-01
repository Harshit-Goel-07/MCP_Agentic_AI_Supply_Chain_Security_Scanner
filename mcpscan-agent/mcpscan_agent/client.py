"""Authenticated HTTP client for MCPScan SaaS agent enrollment, heartbeat, and inventory sync."""

from __future__ import annotations

import platform
from typing import Any

import httpx

from mcpscan_agent import __version__


class AgentApiClient:
    """Communicates with MCPScan SaaS using rotating agent credentials."""

    def __init__(self, api_url: str, credential: str | None = None, timeout: float = 15.0) -> None:
        self.api_url = api_url.rstrip("/")
        self.credential = credential
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "User-Agent": f"mcpscan-agent/{__version__}"}
        if self.credential:
            headers["X-Agent-Credential"] = self.credential
        return headers

    def enroll(self, enrollment_token: str, agent_name: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.api_url}/api/v1/agents/enroll",
                json={
                    "enrollment_token": enrollment_token,
                    "name": agent_name,
                    "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
                    "version": __version__,
                },
            )
            resp.raise_for_status()
            return dict(resp.json())

    def heartbeat(self, *, status_text: str = "connected", server_count: int = 0) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.api_url}/api/v1/agents/heartbeat",
                headers=self._headers(),
                json={
                    "status": status_text,
                    "version": __version__,
                    "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
                    "discovered_server_count": server_count,
                },
            )
            resp.raise_for_status()
            return dict(resp.json())

    def rotate_credential(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.api_url}/api/v1/agents/rotate-credential",
                headers=self._headers(),
            )
            resp.raise_for_status()
            return dict(resp.json())

    def submit_inventory(
        self,
        servers: list[dict[str, Any]],
        *,
        trigger_scan: bool = False,
    ) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.api_url}/api/v1/inventory/submit",
                headers=self._headers(),
                json={
                    "agent_version": __version__,
                    "trigger_scan": trigger_scan,
                    "servers": servers,
                },
            )
            resp.raise_for_status()
            return dict(resp.json())
