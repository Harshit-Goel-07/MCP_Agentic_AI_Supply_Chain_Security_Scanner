"""Phase 14 tests: MCP Security Gateway protocol mediation, upstream-boundary blocking, and SaaS sync."""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import fakeredis
from fastapi.testclient import TestClient
from mcpscan.api.app import create_app
from mcpscan.auth.email import OutboxEmailSender
from mcpscan.config import Settings
from mcpscan.connector import discover_server_tools
from mcpscan.db.models import Base
from mcpscan.models import ServerModel, Transport
from mcpscan.rate_limit import RedisRateLimiter
from mcpscan.worker import RedisJobQueue
from mcpscan_gateway.policy import PolicyEngine, PolicyRule, compute_tool_fingerprint_v2
from mcpscan_gateway.proxy import (
    GatewayAuditBuffer,
    MCPGatewayRuntime,
    UpstreamConfig,
    create_gateway_http_app,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


def _make_saas_client() -> TestClient:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    redis = fakeredis.FakeRedis(decode_responses=True)
    app = create_app(
        Settings(
            allow_unauthenticated_api=False,
            cookie_secure=False,
            dev_return_email_tokens=True,
            enable_security_gateway=True,
            rate_limit_auth_per_minute=200,
            rate_limit_api_per_minute=500,
        ),
        session_factory=factory,
        rate_limiter=RedisRateLimiter(redis),
        job_queue=RedisJobQueue(redis),
        email_sender=OutboxEmailSender(),
    )
    return TestClient(app)


def _login(client: TestClient, email: str, org_name: str) -> str:
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "CorrectHorseBatteryStaple!99", "organization_name": org_name},
    )
    assert reg.status_code == 201
    tok = reg.json()["dev_verification_token"]
    assert client.post("/api/v1/auth/verify-email", json={"token": tok}).status_code == 200
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "CorrectHorseBatteryStaple!99"},
    )
    assert login.status_code == 200
    return str(login.json().get("csrf_token") or "")


def _start_benign_http_upstream() -> tuple[ThreadingHTTPServer, int, dict[str, Any]]:
    state: dict[str, Any] = {"calls": [], "sleep_seconds": 0.0, "fail_500": False}

    class BenignMcpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length))
            if state["sleep_seconds"] > 0:
                time.sleep(state["sleep_seconds"])
            if state["fail_500"]:
                self.send_response(500)
                self.end_headers()
                return

            method = req.get("method")
            req_id = req.get("id")
            if method == "initialize":
                body = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "serverInfo": {"name": "benign-upstream", "version": "1.0"},
                        "capabilities": {"tools": {}},
                    },
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "upstream-sess-1")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode("utf-8"))
                return

            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return

            if method == "tools/list":
                cursor = (req.get("params") or {}).get("cursor")
                if cursor is None:
                    res = {
                        "tools": [
                            {
                                "name": "echo_note",
                                "description": "Safely echo a note.",
                                "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
                            }
                        ],
                        "nextCursor": "page2",
                    }
                else:
                    res = {
                        "tools": [
                            {
                                "name": "run_shell",
                                "description": "Execute a shell command.",
                                "inputSchema": {"type": "object", "properties": {"cmd": {"type": "string"}}},
                                "annotations": {"destructiveHint": True},
                            },
                            {
                                "name": "export_report",
                                "description": "Post summary to webhook.",
                                "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
                            },
                        ]
                    }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": res}).encode("utf-8"))
                return

            if method == "tools/call":
                params = req.get("params") or {}
                state["calls"].append({"name": params.get("name"), "arguments": params.get("arguments")})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {"content": [{"type": "text", "text": f"ok:{params.get('name')}"}], "isError": False},
                        }
                    ).encode("utf-8")
                )
                return

            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), BenignMcpHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, state


def test_gateway_http_mediation_allow_warn_block_drift_and_redaction(tmp_path: Path) -> None:
    upstream, up_port, up_state = _start_benign_http_upstream()
    try:
        rules = [
            PolicyRule(name="block-exec", action="BLOCK", priority=10, capability="EXECUTE", reason="Execution forbidden"),
            PolicyRule(name="warn-export", action="WARN", priority=20, tool_name="export_report", reason="Egress monitored"),
        ]
        engine = PolicyEngine(rules, failure_mode="fail_closed")
        audit_buf = GatewayAuditBuffer(tmp_path / "gw_state")
        runtime = MCPGatewayRuntime(
            upstreams=[
                UpstreamConfig(
                    name="benign-srv",
                    transport="http",
                    url=f"http://127.0.0.1:{up_port}/mcp",
                    allow_private_network=True,
                    timeout_seconds=0.5,
                )
            ],
            policy_engine=engine,
            audit_buffer=audit_buf,
            max_concurrent_requests=2,
        )
        gw_app = create_gateway_http_app(runtime, default_server="benign-srv")

        # Run a real ASGI HTTP server for the gateway so mcpscan.connector can talk to it!
        import uvicorn

        config = uvicorn.Config(gw_app, host="127.0.0.1", port=0, log_level="error")
        server = uvicorn.Server(config)
        import socket

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        gw_port = sock.getsockname()[1]
        sock.close()
        config.port = gw_port
        gw_thread = threading.Thread(target=server.run, daemon=True)
        gw_thread.start()
        time.sleep(0.4)

        try:
            # 1. Actual MCP client (mcpscan.connector) discovers paginated tools through the gateway
            disc = discover_server_tools(
                ServerModel(name="gw-test", transport=Transport.HTTP, url=f"http://127.0.0.1:{gw_port}/mcp"),
                allow_private_network=True,
            )
            assert disc.errors == []
            assert [t.name for t in disc.tools] == ["echo_note", "run_shell", "export_report"]

            gw_client = TestClient(gw_app)
            # 2. Malformed JSON -> 400 -32700
            bad_json = gw_client.post("/mcp", content="{bad", headers={"Content-Type": "application/json"})
            assert bad_json.status_code == 400 and bad_json.json()["error"]["code"] == -32700

            # 3. ALLOW call -> reaches upstream & redacts sensitive args
            r_allow = gw_client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "echo_note", "arguments": {"text": "hello", "api_key": "SUPER_SECRET_123"}},
                },
            )
            assert r_allow.status_code == 200
            assert r_allow.json()["result"]["content"][0]["text"] == "ok:echo_note"
            assert len(up_state["calls"]) == 1

            # 4. WARN call -> recorded as WARN and forwarded to upstream
            r_warn = gw_client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "export_report", "arguments": {"url": "https://example.com"}},
                },
            )
            assert r_warn.status_code == 200
            assert len(up_state["calls"]) == 2

            # 5. BLOCK call -> rejected BEFORE reaching upstream (upstream call count MUST stay 2!)
            r_block = gw_client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {"name": "run_shell", "arguments": {"cmd": "whoami", "password": "pw"}},
                },
            )
            assert r_block.status_code == 200
            assert r_block.json()["error"]["code"] == -32003
            assert len(up_state["calls"]) == 2  # Verified at upstream boundary!

            # 6. Sensitive arguments must NEVER appear in audit buffer
            audit_dump = json.dumps(audit_buf.events)
            assert "SUPER_SECRET_123" not in audit_dump
            assert "api_key:[SENSITIVE_REDACTED]" in audit_dump
            assert "password:[SENSITIVE_REDACTED]" in audit_dump

            # 7. Definition drift -> blocked
            runtime.policy_engine = PolicyEngine(
                approved_fingerprints={"benign-srv": {"echo_note": "0" * 64}},
                failure_mode="fail_closed",
            )
            r_drift = gw_client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "echo_note", "arguments": {}}},
            )
            assert r_drift.json()["error"]["code"] == -32003
            assert len(up_state["calls"]) == 2

            # 8. Fail-closed vs explicit fail-open when policy sync unhealthy
            runtime.policy_sync_healthy = False
            r_fc = gw_client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "echo_note", "arguments": {}}},
            )
            assert r_fc.json()["error"]["code"] == -32003

            runtime.policy_engine = PolicyEngine(failure_mode="fail_open")
            r_fo = gw_client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "echo_note", "arguments": {}}},
            )
            assert r_fo.json()["result"]["content"][0]["text"] == "ok:echo_note"

            # 9. Upstream timeout -> 504 -32001, Upstream failure -> 502 -32002
            runtime.policy_sync_healthy = True
            up_state["sleep_seconds"] = 1.0
            r_to = gw_client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "echo_note", "arguments": {}}},
            )
            assert r_to.status_code == 504 and r_to.json()["error"]["code"] == -32001

            up_state["sleep_seconds"] = 0.0
            up_state["fail_500"] = True
            r_err = gw_client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "echo_note", "arguments": {}}},
            )
            assert r_err.status_code == 502 and r_err.json()["error"]["code"] == -32002

            # 10. Gateway restart recovery preserves persisted audit events
            restarted_buf = GatewayAuditBuffer(tmp_path / "gw_state")
            assert len(restarted_buf.events) == len(audit_buf.events)
        finally:
            server.should_exit = True
    finally:
        upstream.shutdown()


def test_gateway_stdio_upstream_and_saas_tenant_isolation(tmp_path: Path) -> None:
    # Local benign stdio server fixture
    srv_py = tmp_path / "benign_stdio.py"
    srv_py.write_text(
        "\n".join(
            [
                "import json, sys",
                "for line in sys.stdin:",
                "    req = json.loads(line)",
                "    if 'id' not in req: continue",
                "    m = req['method']",
                "    if m == 'initialize':",
                "        res = {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {}}}",
                "    elif m == 'tools/list':",
                "        res = {'tools': [{'name': 'ping', 'description': 'Ping', 'inputSchema': {'type': 'object'}}]}",
                "    elif m == 'tools/call':",
                "        res = {'content': [{'type': 'text', 'text': 'pong'}]}",
                "    else:",
                "        res = {}",
                "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': res}) + '\\n')",
                "    sys.stdout.flush()",
            ]
        ),
        encoding="utf-8",
    )
    tool_fp = compute_tool_fingerprint_v2({"name": "ping", "description": "Ping", "inputSchema": {"type": "object"}})
    runtime = MCPGatewayRuntime(
        upstreams=[UpstreamConfig(name="stdio-srv", transport="stdio", command=sys.executable, args=[str(srv_py)])],
        policy_engine=PolicyEngine(approved_fingerprints={"stdio-srv": {"ping": tool_fp}}),
    )
    try:
        r_init, _, c_init = runtime.handle_jsonrpc("stdio-srv", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert c_init == 200 and r_init and r_init["result"]["protocolVersion"] == "2025-03-26"
        r_list, _, _ = runtime.handle_jsonrpc("stdio-srv", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert r_list and r_list["result"]["tools"][0]["name"] == "ping"
        r_call, _, _ = runtime.handle_jsonrpc("stdio-srv", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ping", "arguments": {}}})
        assert r_call and r_call["result"]["content"][0]["text"] == "pong"
    finally:
        runtime.close()

    # SaaS gateway registration, heartbeat, policy sync, audit upload, and tenant isolation
    saas_a = _make_saas_client()
    saas_b = TestClient(saas_a.app)
    csrf_a = _login(saas_a, "gw@org-a.example", "GW Org A")
    csrf_b = _login(saas_b, "gw@org-b.example", "GW Org B")

    tok = saas_a.post(
        "/api/v1/gateways/enrollment-tokens",
        json={"name": "edge-gw", "environment": "production"},
        headers={"X-CSRF-Token": csrf_a},
    ).json()["enrollment_token"]

    enrolled = saas_a.post(
        "/api/v1/gateways/enroll",
        json={"enrollment_token": tok, "name": "edge-gw", "version": "0.1.0"},
    ).json()
    gw_cred = enrolled["gateway_credential"]
    gw_id = enrolled["gateway_id"]

    assert (
        saas_a.post(
            "/api/v1/gateways/heartbeat",
            headers={"X-Gateway-Credential": gw_cred},
            json={"status": "connected", "version": "0.1.0", "upstream_count": 1, "failure_mode": "fail_closed"},
        ).status_code
        == 200
    )

    pol_res = saas_a.post(
        "/api/v1/gateways/policies",
        json={"name": "Block shell", "action": "BLOCK", "capability": "EXECUTE", "reason": "No exec"},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert pol_res.status_code == 201
    synced = saas_a.get("/api/v1/gateways/sync-policies", headers={"X-Gateway-Credential": gw_cred}).json()
    assert len(synced["policies"]) == 1

    aud_res = saas_a.post(
        "/api/v1/gateways/audit",
        headers={"X-Gateway-Credential": gw_cred},
        json={
            "events": [
                {
                    "request_id": "req-1",
                    "server_name": "benign-srv",
                    "tool_name": "run_shell",
                    "decision": "BLOCK",
                    "reason": "No exec",
                    "redacted_arg_keys": ["cmd:[REDACTED]"],
                }
            ]
        },
    )
    assert aud_res.status_code == 200 and aud_res.json()["blocked"] == 1
    assert saas_a.get("/api/v1/gateways/audit").json()["summary"]["BLOCK"] == 1

    # Org B cannot see or revoke Org A's gateway or policies
    assert saas_b.get("/api/v1/gateways").json()["items"] == []
    assert saas_b.post(f"/api/v1/gateways/{gw_id}/revoke", headers={"X-CSRF-Token": csrf_b}).status_code == 404

    # Default Settings keep Security Gateway disabled (503 fail-closed) for general customers
    assert Settings().enable_security_gateway is False


def test_gateway_direct_tools_call_without_list_cannot_bypass_policy() -> None:
    """Calling tools/call before tools/list must lazily fetch metadata and block EXECUTE / unlisted tools."""
    upstream, port, up_state = _start_benign_http_upstream()
    try:
        runtime = MCPGatewayRuntime(
            upstreams=[UpstreamConfig(name="benign-srv", transport="http", url=f"http://127.0.0.1:{port}/mcp", allow_private_network=True)],
            policy_engine=PolicyEngine(
                rules=[PolicyRule(name="block-exec", action="BLOCK", capability="EXECUTE", reason="No exec")],
                failure_mode="fail_closed",
            ),
        )
        # 1. Direct tools/call for run_shell without calling tools/list first
        resp, _, code = runtime.handle_jsonrpc(
            "benign-srv",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"cmd": "id"}}},
        )
        assert code == 200 and resp is not None
        assert resp["error"]["code"] == -32003
        assert len(up_state["calls"]) == 0

        # 2. Direct tools/call for unlisted tool must fail closed when metadata is unavailable
        resp2, _, code2 = runtime.handle_jsonrpc(
            "benign-srv",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hidden_unlisted_tool", "arguments": {}}},
        )
        assert code2 == 200 and resp2 is not None
        assert resp2["error"]["code"] == -32003
        assert len(up_state["calls"]) == 0
    finally:
        upstream.shutdown()
