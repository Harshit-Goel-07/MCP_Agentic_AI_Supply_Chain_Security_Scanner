"""MCP protocol-mediating security gateway (Streamable HTTP, stdio, legacy SSE) with audit persistence."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Header, Request, Response

from mcpscan_gateway import __version__
from mcpscan_gateway.policy import (
    PolicyEngine,
    ToolSnapshot,
    compute_tool_fingerprint_v2,
    extract_redacted_arg_keys,
    infer_tool_capabilities_and_risk,
)

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")


@dataclass
class UpstreamConfig:
    name: str
    transport: Literal["stdio", "http", "sse"]
    command: str | None = None
    args: list[str] = field(default_factory=list)
    url: str | None = None
    allow_private_network: bool = False
    allowed_env_keys: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    timeout_seconds: float = 10.0


class GatewayAuditBuffer:
    """Bounded local audit persistence for restart recovery and SaaS telemetry flush."""

    def __init__(self, state_dir: Path | None = None, max_items: int = 500) -> None:
        self.state_dir = state_dir
        self.max_items = max_items
        self._lock = threading.Lock()
        self.events: list[dict[str, Any]] = []
        if self.state_dir is not None:
            self._load()

    def _path(self) -> Path | None:
        return (self.state_dir / "gateway_audit_buffer.json") if self.state_dir else None

    def _load(self) -> None:
        p = self._path()
        if p and p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    self.events = data[-self.max_items :]
            except (OSError, json.JSONDecodeError):
                self.events = []

    def _save(self) -> None:
        p = self._path()
        if p:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(self.events[-self.max_items :], indent=2), encoding="utf-8")

    def record(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.events.append(event)
            self.events = self.events[-self.max_items :]
            self._save()

    def flush_to_saas(self, api_url: str, gateway_credential: str, *, timeout: float = 10.0) -> int:
        with self._lock:
            if not self.events:
                return 0
            batch = list(self.events[:200])
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(
                f"{api_url.rstrip('/')}/api/v1/gateways/audit",
                headers={"X-Gateway-Credential": gateway_credential},
                json={"events": batch},
            )
            resp.raise_for_status()
        with self._lock:
            self.events = self.events[len(batch) :]
            self._save()
        return len(batch)


class _StdioUpstreamClient:
    """Managed local stdio MCP server process with minimal environment and auto-reconnection."""

    def __init__(self, cfg: UpstreamConfig) -> None:
        self.cfg = cfg
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._initialized = False

    def _build_env(self) -> dict[str, str]:
        safe = {
            k: os.environ[k]
            for k in ("PATH", "SystemRoot", "TEMP", "TMP", "PATHEXT")
            if k in os.environ
        }
        for k in self.cfg.allowed_env_keys:
            if k in self.cfg.env:
                safe[k] = self.cfg.env[k]
        return safe

    def _start(self) -> subprocess.Popen[str]:
        if not self.cfg.command:
            raise RuntimeError("stdio upstream missing command.")
        tokens = self.cfg.command.split()
        cmd0 = (
            sys.executable
            if tokens[0] in ("python", "python3", "python.exe")
            else (shutil.which(tokens[0]) or tokens[0])
        )
        parts = [cmd0, *(self.cfg.args if self.cfg.args else tokens[1:])]
        self._proc = subprocess.Popen(
            parts,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            env=self._build_env(),
        )
        self._initialized = False
        return self._proc

    def close(self) -> None:
        with self._lock:
            if self._proc is not None:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
                except Exception:
                    pass
                self._proc = None
                self._initialized = False

    def send(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            for attempt in range(2):
                if self._proc is None or self._proc.poll() is not None:
                    self._start()
                assert self._proc is not None and self._proc.stdin and self._proc.stdout
                try:
                    self._proc.stdin.write(json.dumps(payload) + "\n")
                    self._proc.stdin.flush()
                    if "id" not in payload:
                        if payload.get("method") == "notifications/initialized":
                            self._initialized = True
                        return None

                    result_box: dict[str, Any] = {}
                    err_box: list[BaseException] = []

                    def _read(
                        out_box: dict[str, Any] = result_box,
                        exc_box: list[BaseException] = err_box,
                    ) -> None:
                        try:
                            assert self._proc and self._proc.stdout
                            line = self._proc.stdout.readline()
                            if not line:
                                raise EOFError("Upstream closed stdout.")
                            out_box["data"] = json.loads(line)
                        except BaseException as exc:
                            exc_box.append(exc)

                    t = threading.Thread(target=_read, daemon=True)
                    t.start()
                    t.join(timeout=self.cfg.timeout_seconds)
                    if t.is_alive():
                        self._proc.kill()
                        self._proc = None
                        raise TimeoutError(f"Upstream '{self.cfg.name}' timed out after {self.cfg.timeout_seconds}s.")
                    if err_box:
                        raise err_box[0]
                    return dict(result_box["data"])
                except (BrokenPipeError, EOFError, OSError):
                    if self._proc is not None:
                        self._proc.kill()
                        self._proc = None
                    if attempt == 1:
                        raise
            raise RuntimeError("Upstream reconnection failed.")


class MCPGatewayRuntime:
    """Protocol-mediating MCP security gateway runtime."""

    def __init__(
        self,
        *,
        upstreams: list[UpstreamConfig],
        policy_engine: PolicyEngine | None = None,
        audit_buffer: GatewayAuditBuffer | None = None,
        gateway_id: str = "local-gateway",
        org_id: str = "local-org",
        max_concurrent_requests: int = 32,
        policy_sync_healthy: bool = True,
    ) -> None:
        self.upstreams = {u.name: u for u in upstreams}
        self.policy_engine = policy_engine or PolicyEngine()
        self.audit_buffer = audit_buffer or GatewayAuditBuffer()
        self.gateway_id = gateway_id
        self.org_id = org_id
        self.policy_sync_healthy = policy_sync_healthy
        self._semaphore = threading.BoundedSemaphore(max_concurrent_requests)
        self._stdio_clients: dict[str, _StdioUpstreamClient] = {}
        self._http_sessions: dict[str, str] = {}
        self._tool_cache: dict[tuple[str, str], ToolSnapshot] = {}

    def close(self) -> None:
        for client in self._stdio_clients.values():
            client.close()
        self._stdio_clients.clear()

    def _validate_http_url(self, cfg: UpstreamConfig) -> str:
        if not cfg.url:
            raise ValueError(f"Upstream '{cfg.name}' missing url.")
        try:
            from mcpscan.connector.url_guard import validate_and_resolve_url

            return validate_and_resolve_url(
                cfg.url, allow_private_network=cfg.allow_private_network
            ).original_url
        except ImportError:
            parsed = urlsplit(cfg.url)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                raise ValueError("Invalid upstream HTTP URL.") from None
            return cfg.url

    def _forward_upstream(
        self,
        server_name: str,
        payload: dict[str, Any],
        gateway_session_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        cfg = self.upstreams.get(server_name)
        if cfg is None:
            raise KeyError(f"Unknown upstream server '{server_name}'.")

        if cfg.transport == "stdio":
            client = self._stdio_clients.get(server_name)
            if client is None:
                client = _StdioUpstreamClient(cfg)
                self._stdio_clients[server_name] = client
            return client.send(payload), gateway_session_id

        if cfg.transport in {"http", "sse"}:
            target_url = self._validate_http_url(cfg)
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
            upstream_sid = self._http_sessions.get(f"{server_name}:{gateway_session_id or 'default'}")
            if upstream_sid:
                headers["Mcp-Session-Id"] = upstream_sid
            with httpx.Client(timeout=cfg.timeout_seconds, follow_redirects=False) as http_client:
                resp = http_client.post(target_url, json=payload, headers=headers)
                if 300 <= resp.status_code < 400:
                    raise PermissionError("Upstream HTTP redirects are forbidden.")
                new_sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
                if new_sid and gateway_session_id:
                    self._http_sessions[f"{server_name}:{gateway_session_id}"] = new_sid
                if resp.status_code == 202 or "id" not in payload:
                    return None, new_sid or gateway_session_id
                resp.raise_for_status()
                ct = (resp.headers.get("content-type") or "").lower()
                if "text/event-stream" in ct:
                    for line in resp.text.splitlines():
                        if line.startswith("data:"):
                            raw = line[5:].strip()
                            if raw:
                                return dict(json.loads(raw)), new_sid or gateway_session_id
                    raise ValueError("Empty SSE response from upstream.")
                return dict(resp.json()), new_sid or gateway_session_id

        raise ValueError(f"Unsupported upstream transport '{cfg.transport}'.")

    def _record_audit(
        self,
        *,
        request_id: str,
        server_name: str,
        tool_name: str | None,
        method: str,
        decision: str,
        reason: str,
        capabilities: list[str] | None = None,
        arguments: dict[str, Any] | None = None,
        latency_ms: float | None = None,
    ) -> None:
        self.audit_buffer.record(
            {
                "request_id": request_id,
                "server_name": server_name,
                "tool_name": tool_name,
                "method": method,
                "decision": decision,
                "reason": reason,
                "capability_summary": ",".join(capabilities or []),
                "redacted_arg_keys": extract_redacted_arg_keys(arguments),
                "latency_ms": round(latency_ms, 2) if latency_ms is not None else None,
                "event_timestamp": datetime.now(UTC).isoformat(),
            }
        )

    def _cache_tools_from_list_result(self, server_name: str, res: Any) -> int:
        tools = res.get("tools", []) if isinstance(res, dict) else []
        for tool in tools:
            if isinstance(tool, dict) and tool.get("name"):
                t_name = str(tool["name"])
                fp = compute_tool_fingerprint_v2(tool)
                caps, risk = infer_tool_capabilities_and_risk(tool)
                self._tool_cache[(server_name, t_name)] = ToolSnapshot(
                    name=t_name,
                    fingerprint_v2=fp,
                    capabilities=caps,
                    risk_level=risk,
                )
        return len(tools)

    def _refresh_tool_cache(self, server_name: str, session_id: str | None) -> None:
        """Lazily populate tool metadata on cache miss so direct tools/call cannot bypass rules."""
        cursor: str | None = None
        for _ in range(20):
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            req = {
                "jsonrpc": "2.0",
                "id": f"gw-list-{uuid.uuid4().hex[:8]}",
                "method": "tools/list",
                "params": params,
            }
            try:
                resp, _ = self._forward_upstream(server_name, req, session_id)
            except Exception:
                return
            if not isinstance(resp, dict):
                return
            res = resp.get("result")
            self._cache_tools_from_list_result(server_name, res)
            next_cursor = res.get("nextCursor") if isinstance(res, dict) else None
            if not isinstance(next_cursor, str) or not next_cursor:
                return
            cursor = next_cursor

    def handle_jsonrpc(
        self,
        server_name: str,
        payload: Any,
        *,
        session_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None, int]:
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str):
            req_id = payload.get("id") if isinstance(payload, dict) else None
            return (
                {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request."}},
                session_id,
                400,
            )

        if not self._semaphore.acquire(blocking=False):
            return (
                {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "error": {"code": -32008, "message": "Gateway backpressure limit exceeded; retry later."},
                },
                session_id,
                429,
            )

        started = time.monotonic()
        req_id = str(payload.get("id") if payload.get("id") is not None else f"notif-{uuid.uuid4().hex[:8]}")
        method = str(payload["method"])
        active_sid = session_id or (f"gw-{uuid.uuid4().hex[:12]}" if method == "initialize" else None)

        try:
            if server_name not in self.upstreams:
                return (
                    {"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": -32004, "message": f"Unknown server '{server_name}'."}},
                    active_sid,
                    404,
                )

            if method == "tools/call":
                raw_params = payload.get("params")
                params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
                tool_name = str(params.get("name") or "")
                raw_args = params.get("arguments")
                arguments: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}
                if not tool_name:
                    return (
                        {"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": -32602, "message": "Missing tool name."}},
                        active_sid,
                        400,
                    )

                meta = self._tool_cache.get((server_name, tool_name))
                if meta is None and self.policy_sync_healthy:
                    self._refresh_tool_cache(server_name, active_sid)
                    meta = self._tool_cache.get((server_name, tool_name))
                decision = self.policy_engine.evaluate_tool_call(
                    server_name=server_name,
                    tool_name=tool_name,
                    tool_meta=meta,
                    policy_sync_healthy=self.policy_sync_healthy,
                )
                elapsed = (time.monotonic() - started) * 1000.0
                self._record_audit(
                    request_id=req_id,
                    server_name=server_name,
                    tool_name=tool_name,
                    method=method,
                    decision=decision.decision,
                    reason=decision.reason,
                    capabilities=meta.capabilities if meta else [],
                    arguments=arguments,
                    latency_ms=elapsed,
                )
                if decision.decision == "BLOCK":
                    return (
                        {
                            "jsonrpc": "2.0",
                            "id": payload.get("id"),
                            "error": {
                                "code": -32003,
                                "message": f"Blocked by MCPScan Security Gateway: {decision.reason}",
                                "data": {"decision": "BLOCK", "request_id": req_id},
                            },
                        },
                        active_sid,
                        200,
                    )

            upstream_resp, out_sid = self._forward_upstream(server_name, payload, active_sid)

            if method == "initialize" and isinstance(upstream_resp, dict):
                res = upstream_resp.get("result")
                if isinstance(res, dict) and not res.get("protocolVersion"):
                    res["protocolVersion"] = SUPPORTED_PROTOCOL_VERSIONS[0]

            if method == "tools/list" and isinstance(upstream_resp, dict):
                res = upstream_resp.get("result")
                tool_count = self._cache_tools_from_list_result(server_name, res)
                self._record_audit(
                    request_id=req_id,
                    server_name=server_name,
                    tool_name=None,
                    method=method,
                    decision="ALLOW",
                    reason=f"Enumerated {tool_count} tool(s).",
                    latency_ms=(time.monotonic() - started) * 1000.0,
                )

            if upstream_resp is None:
                return None, out_sid or active_sid, 202
            return upstream_resp, out_sid or active_sid, 200

        except (TimeoutError, httpx.TimeoutException) as exc:
            self._record_audit(
                request_id=req_id,
                server_name=server_name,
                tool_name=None,
                method=method,
                decision="BLOCK",
                reason=f"upstream_timeout: {exc}",
                latency_ms=(time.monotonic() - started) * 1000.0,
            )
            return (
                {"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": -32001, "message": str(exc)}},
                active_sid,
                504,
            )
        except Exception as exc:
            self._record_audit(
                request_id=req_id,
                server_name=server_name,
                tool_name=None,
                method=method,
                decision="BLOCK",
                reason=f"upstream_error: {type(exc).__name__}",
                latency_ms=(time.monotonic() - started) * 1000.0,
            )
            return (
                {"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": -32002, "message": f"Upstream error: {exc}"}},
                active_sid,
                502,
            )
        finally:
            self._semaphore.release()


def create_gateway_http_app(runtime: MCPGatewayRuntime, *, default_server: str | None = None) -> FastAPI:
    """Create Streamable HTTP MCP gateway FastAPI app."""
    gw_app = FastAPI(title="MCPScan Security Gateway", version=__version__)

    @gw_app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "gateway_id": runtime.gateway_id,
            "upstreams": list(runtime.upstreams.keys()),
        }

    async def _handle_mcp(request: Request, server_name: str, mcp_session_id: str | None) -> Response:
        try:
            body = await request.json()
        except Exception:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Malformed JSON."}}
            return Response(content=json.dumps(err), media_type="application/json", status_code=400)

        resp_body, out_sid, code = runtime.handle_jsonrpc(server_name, body, session_id=mcp_session_id)
        headers = {"Mcp-Session-Id": out_sid} if out_sid else {}
        if resp_body is None:
            return Response(status_code=202, headers=headers)
        return Response(
            content=json.dumps(resp_body),
            media_type="application/json",
            status_code=code,
            headers=headers,
        )

    @gw_app.post("/mcp")
    async def mcp_default(
        request: Request,
        mcp_session_id: str | None = Header(default=None, alias="Mcp-Session-Id"),
    ) -> Response:
        target = default_server or next(iter(runtime.upstreams.keys()), "")
        return await _handle_mcp(request, target, mcp_session_id)

    @gw_app.post("/mcp/{server_name}")
    async def mcp_named(
        server_name: str,
        request: Request,
        mcp_session_id: str | None = Header(default=None, alias="Mcp-Session-Id"),
    ) -> Response:
        return await _handle_mcp(request, server_name, mcp_session_id)

    return gw_app


def serve_stdio(runtime: MCPGatewayRuntime, server_name: str) -> None:
    """Run MCP stdio mediation loop over stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Malformed JSON."}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        resp, _, _ = runtime.handle_jsonrpc(server_name, payload)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
