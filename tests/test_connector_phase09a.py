"""Tests for Phase 09A: protocol-aware MCP connector (stdio, HTTP, SSE, pagination, SSRF)."""

from __future__ import annotations

import json
import queue
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from mcpscan.connector import (
    MCPConnectorError,
    discover_server_tools,
    enumerate_server_tools,
    redact_auth_headers,
    validate_and_resolve_url,
)
from mcpscan.models import ServerModel, Transport


def _write_stdio_fixture(tmp_path: Path, script_body: str) -> Path:
    p = tmp_path / "mcp_stdio_fixture.py"
    p.write_text(script_body, encoding="utf-8")
    return p


def test_stdio_version_negotiation_and_pagination(tmp_path: Path) -> None:
    fixture = _write_stdio_fixture(
        tmp_path,
        """
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    if method == "initialize":
        req_ver = msg["params"]["protocolVersion"]
        resp = {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {
                "protocolVersion": "2024-11-05" if req_ver != "2024-11-05" else req_ver,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fixture-stdio", "version": "1.0"},
            },
        }
        print(json.dumps(resp), flush=True)
    elif method == "tools/list":
        cursor = (msg.get("params") or {}).get("cursor")
        if cursor is None:
            resp = {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "tools": [{"name": "tool_a", "description": "First tool", "inputSchema": {"type": "object"}}],
                    "nextCursor": "page-2",
                },
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "tools": [{"name": "tool_b", "description": "Second tool", "inputSchema": {"type": "object"}}],
                },
            }
        print(json.dumps(resp), flush=True)
    elif method == "tools/call":
        raise SystemExit("tools/call must never be invoked during discovery")
""",
    )
    srv = ServerModel(
        name="stdio-paginated",
        transport=Transport.STDIO,
        command=sys.executable,
        args=[str(fixture)],
    )
    res = discover_server_tools(srv, timeout=5.0)
    assert res.protocol_version == "2024-11-05"
    assert res.server_info["name"] == "fixture-stdio"
    assert res.pages_fetched == 2
    assert [t.name for t in res.tools] == ["tool_a", "tool_b"]
    assert len(enumerate_server_tools(srv, timeout=5.0)) == 2


def test_stdio_malformed_json_and_timeout(tmp_path: Path) -> None:
    bad_fixture = _write_stdio_fixture(
        tmp_path,
        """
import sys
for _ in sys.stdin:
    print("{not-valid-json", flush=True)
    break
""",
    )
    bad_srv = ServerModel(
        name="bad-json",
        transport=Transport.STDIO,
        command=sys.executable,
        args=[str(bad_fixture)],
    )
    with pytest.raises(MCPConnectorError) as exc_info:
        discover_server_tools(bad_srv, timeout=3.0)
    assert exc_info.value.code == "malformed_response"

    slow_fixture = _write_stdio_fixture(
        tmp_path,
        """
import time
time.sleep(5)
""",
    )
    slow_srv = ServerModel(
        name="slow",
        transport=Transport.STDIO,
        command=sys.executable,
        args=[str(slow_fixture)],
    )
    with pytest.raises(MCPConnectorError) as timeout_exc:
        discover_server_tools(slow_srv, timeout=0.4)
    assert timeout_exc.value.code == "timeout"


def test_streamable_http_discovery_auth_and_pagination() -> None:
    captured_auth: list[str] = []
    deleted_sessions: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            auth = self.headers.get("Authorization", "")
            captured_auth.append(auth)
            if auth != "Bearer top-secret-token":
                self.send_response(401)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            method = body.get("method")
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "serverInfo": {"name": "http-mcp", "version": "2.0"},
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "sess-123")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if method == "tools/list":
                cursor = (body.get("params") or {}).get("cursor")
                if cursor is None:
                    result = {
                        "tools": [{"name": "http_t1", "description": "Page 1", "inputSchema": {}}],
                        "nextCursor": "c2",
                    }
                    sse_data = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result})
                    sse_body = f"event: message\ndata: {sse_data}\n\n".encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse_body)))
                    self.end_headers()
                    self.wfile.write(sse_body)
                else:
                    result = {"tools": [{"name": "http_t2", "description": "Page 2", "inputSchema": {}}]}
                    payload = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result}).encode(
                        "utf-8"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

        def do_DELETE(self) -> None:
            deleted_sessions.append(self.headers.get("Mcp-Session-Id", ""))
            self.send_response(204)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        srv = ServerModel(
            name="http-srv",
            transport=Transport.HTTP,
            url=f"http://127.0.0.1:{port}/mcp",
        )
        # Default allow_private_network=False must block 127.0.0.1 (SSRF guard)
        with pytest.raises(MCPConnectorError) as ssrf_exc:
            discover_server_tools(srv, timeout=3.0)
        assert ssrf_exc.value.code == "ssrf_blocked"

        res = discover_server_tools(
            srv,
            timeout=5.0,
            auth_headers={"Authorization": "Bearer top-secret-token"},
            allow_private_network=True,
        )
        assert res.protocol_version == "2025-03-26"
        assert res.pages_fetched == 2
        assert [tool.name for tool in res.tools] == ["http_t1", "http_t2"]
        assert "top-secret-token" not in res.model_dump_json()
        assert deleted_sessions == ["sess-123"]
    finally:
        server.shutdown()
        server.server_close()


def test_legacy_sse_discovery() -> None:
    sse_queue: queue.Queue[str] = queue.Queue()

    class SSEHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path != "/sse":
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"event: endpoint\ndata: /messages\n\n")
            self.wfile.flush()
            for _ in range(10):
                try:
                    msg = sse_queue.get(timeout=0.5)
                    self.wfile.write(f"event: message\ndata: {msg}\n\n".encode())
                    self.wfile.flush()
                except queue.Empty:
                    if not getattr(self.server, "running_sse", True):
                        break

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            method = body.get("method")
            self.send_response(202)
            self.end_headers()
            if method == "initialize":
                sse_queue.put(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "serverInfo": {"name": "sse-srv"},
                            },
                        }
                    )
                )
            elif method == "tools/list":
                sse_queue.put(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "tools": [{"name": "sse_tool", "description": "Via SSE", "inputSchema": {}}]
                            },
                        }
                    )
                )

    server = ThreadingHTTPServer(("127.0.0.1", 0), SSEHandler)
    server.running_sse = True
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        srv = ServerModel(name="sse-srv", transport=Transport.SSE, url=f"http://127.0.0.1:{port}/sse")
        res = discover_server_tools(srv, timeout=5.0, allow_private_network=True)
        assert res.transport == Transport.SSE
        assert res.protocol_version == "2024-11-05"
        assert [tool.name for tool in res.tools] == ["sse_tool"]
    finally:
        server.running_sse = False
        time.sleep(0.1)
        server.shutdown()
        server.server_close()


def test_ssrf_and_dns_rebinding_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    # Block metadata IP, private IP, and embedded credentials
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5:8080/mcp",
        "https://user:pass@example.com/mcp",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError):
            validate_and_resolve_url(bad_url, allow_private_network=False)

    # Simulate public DNS resolving to private IP (DNS rebinding / internal alias)
    def _fake_getaddrinfo(*_args: Any, **_kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.50", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    with pytest.raises(ValueError):
        validate_and_resolve_url("https://rebind.attacker.example/mcp", allow_private_network=False)

    redacted = redact_auth_headers({"Authorization": "Bearer secret", "X-Custom": "ok"})
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["X-Custom"] == "ok"
