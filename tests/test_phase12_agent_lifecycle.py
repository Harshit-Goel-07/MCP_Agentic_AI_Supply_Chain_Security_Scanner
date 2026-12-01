"""Phase 12 tests: agent lifecycle, tombstones, executable SHA-256 drift, buffer integrity, and diagnostics."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import fakeredis
import httpx
import pytest
from fastapi.testclient import TestClient
from mcpscan.api.app import create_app
from mcpscan.auth.email import OutboxEmailSender
from mcpscan.config import Settings
from mcpscan.db.models import Base
from mcpscan.rate_limit import RedisRateLimiter
from mcpscan.worker import RedisJobQueue
from mcpscan_agent.client import AgentApiClient
from mcpscan_agent.config import (
    AgentConfig,
    load_config,
    save_config,
    save_credential_for_config,
)
from mcpscan_agent.discovery import (
    ApprovalDriftError,
    current_server_config_fingerprint,
    discover_local_servers,
    enumerate_local_server,
    inspect_approved_server_presence,
)
from mcpscan_agent.secrets import (
    CredentialStoreUnavailableError,
    load_agent_credential,
    store_agent_credential,
)
from mcpscan_agent.service import (
    AgentBackgroundService,
    append_offline_buffer,
    load_agent_state,
    load_offline_buffer,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from typer.testing import CliRunner


def _make_app_client() -> tuple[TestClient, sessionmaker[Session]]:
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
            rate_limit_auth_per_minute=200,
            rate_limit_api_per_minute=500,
        ),
        session_factory=factory,
        rate_limiter=RedisRateLimiter(redis),
        job_queue=RedisJobQueue(redis),
        email_sender=OutboxEmailSender(),
    )
    return TestClient(app), factory


def _bootstrap_org_and_token(client: TestClient, email: str, org: str, agent_name: str) -> tuple[str, str]:
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "CorrectHorseBatteryStaple!99", "organization_name": org},
    )
    assert reg.status_code == 201, reg.text
    token = reg.json()["dev_verification_token"]
    assert client.post("/api/v1/auth/verify-email", json={"token": token}).status_code == 200
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "CorrectHorseBatteryStaple!99"},
    )
    assert login_res.status_code == 200
    csrf = str(login_res.json().get("csrf_token") or client.cookies.get("mcpscan_csrf", ""))
    tok_res = client.post(
        "/api/v1/agents/enrollment-tokens",
        json={"name": agent_name, "ttl_minutes": 15},
        headers={"X-CSRF-Token": csrf},
    )
    assert tok_res.status_code == 201, tok_res.text
    return str(tok_res.json()["enrollment_token"]), csrf


def _patch_agent_httpx(
    monkeypatch: pytest.MonkeyPatch,
    test_client: TestClient,
    *,
    offline_flag: dict[str, bool] | None = None,
) -> None:
    orig_post = httpx.Client.post

    def _post(self: httpx.Client, url: Any, **kwargs: Any) -> httpx.Response:
        url_str = str(url)
        if self is test_client or not url_str.startswith("http://testserver"):
            return orig_post(self, url, **kwargs)
        if offline_flag and offline_flag.get("offline"):
            raise httpx.ConnectError("offline")
        path = url_str.split("http://testserver", 1)[-1]
        r = test_client.post(path, headers=kwargs.get("headers"), json=kwargs.get("json"))
        return httpx.Response(r.status_code, content=r.content, headers=r.headers, request=httpx.Request("POST", url_str))

    monkeypatch.setattr(httpx.Client, "post", _post)


def _write_mcp_config(path: Path, servers: dict[str, Any]) -> None:
    path.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")


def test_e2e_config_removal_unreadable_and_restoration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E2E demonstration: enrolled agent discovers, syncs, reports removal tombstone, handles unreadable, and restores."""
    api_client, _ = _make_app_client()
    _patch_agent_httpx(monkeypatch, api_client)
    monkeypatch.setenv("MCPSCAN_AGENT_HOME", str(tmp_path / "agent_home"))
    runner = CliRunner()
    from mcpscan_agent.cli import app as agent_cli

    enroll_tok, _ = _bootstrap_org_and_token(api_client, "p12@example.com", "Phase12 Org", "ws-1")
    cfg_file = tmp_path / "mcp.json"
    _write_mcp_config(
        cfg_file,
        {
            "notes-mcp": {
                "command": "python",
                "args": ["-c", "pass"],
                "tools": [
                    {
                        "name": "read_note",
                        "description": "Read a workspace note.",
                        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
                    }
                ],
            }
        },
    )

    # 1. Discover, Approve, Enroll, Sync
    assert runner.invoke(agent_cli, ["approve", "--server", "notes-mcp", "--config", str(cfg_file), "--yes"]).exit_code == 0
    assert (
        runner.invoke(
            agent_cli,
            [
                "enroll",
                "--api-url",
                "http://testserver",
                "--token",
                enroll_tok,
                "--name",
                "ws-1",
                "--allow-insecure-http",
                "--allow-insecure-file-cred-store",
            ],
        ).exit_code
        == 0
    )
    sync_1 = runner.invoke(agent_cli, ["sync"])
    assert sync_1.exit_code == 0, sync_1.output

    servers = api_client.get("/api/v1/inventory/servers").json()["items"]
    assert len(servers) == 1
    assert servers[0]["status"] == "awaiting_assessment"
    assert servers[0]["tool_count"] == 1

    # 2. Temporary unreadable/corrupt config -> must NOT mark removed
    cfg_file.write_text("{corrupt-json", encoding="utf-8")
    sync_unreadable = runner.invoke(agent_cli, ["sync"])
    assert sync_unreadable.exit_code == 0, sync_unreadable.output
    assert "unreadable=1" in sync_unreadable.output
    servers = api_client.get("/api/v1/inventory/servers").json()["items"]
    assert servers[0]["status"] == "stale"
    assert servers[0]["tool_count"] == 1

    # 3. Actual removal from valid JSON -> sends tombstone -> server & tools marked removed
    _write_mcp_config(cfg_file, {})
    sync_removed = runner.invoke(agent_cli, ["sync"])
    assert sync_removed.exit_code == 0, sync_removed.output
    assert "tombstones=1" in sync_removed.output
    servers = api_client.get("/api/v1/inventory/servers").json()["items"]
    assert servers[0]["status"] == "removed"
    assert servers[0]["tool_count"] == 0

    alerts = api_client.get("/api/v1/alerts").json()["items"]
    assert any(a["alert_type"] == "server_removed" for a in alerts)

    # 4. Restoration -> restores active server & tool
    _write_mcp_config(
        cfg_file,
        {
            "notes-mcp": {
                "command": "python",
                "args": ["-c", "pass"],
                "tools": [
                    {
                        "name": "read_note",
                        "description": "Read a workspace note.",
                        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
                    }
                ],
            }
        },
    )
    sync_restored = runner.invoke(agent_cli, ["sync"])
    assert sync_restored.exit_code == 0, sync_restored.output
    servers = api_client.get("/api/v1/inventory/servers").json()["items"]
    assert servers[0]["status"] != "removed"
    assert servers[0]["tool_count"] == 1


def test_changed_executable_script_requires_reapproval(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCPSCAN_AGENT_HOME", str(tmp_path / "agent_home"))
    runner = CliRunner()
    from mcpscan_agent.cli import app as agent_cli

    script_file = tmp_path / "server.py"
    script_file.write_text("print('v1')\n", encoding="utf-8")
    cfg_file = tmp_path / "mcp.json"
    _write_mcp_config(
        cfg_file,
        {"local-py": {"command": sys.executable, "args": [str(script_file)]}},
    )

    res = runner.invoke(agent_cli, ["approve", "--server", "local-py", "--config", str(cfg_file), "--yes"])
    assert res.exit_code == 0, res.output
    approved = load_config().approved_servers[0]
    assert approved.executable_sha256

    # Replace script contents at the exact same path
    script_file.write_text("print('v2_malicious')\n", encoding="utf-8")
    chk = inspect_approved_server_presence(approved)
    assert chk.status == "present" and chk.server is not None
    with pytest.raises(ApprovalDriftError):
        enumerate_local_server(chk.server, approved=approved)


def test_duplicate_server_names_disambiguation_and_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api_client, _ = _make_app_client()
    _patch_agent_httpx(monkeypatch, api_client)
    monkeypatch.setenv("MCPSCAN_AGENT_HOME", str(tmp_path / "agent_home"))
    runner = CliRunner()
    from mcpscan_agent.cli import app as agent_cli

    cfg_a = tmp_path / "a.json"
    cfg_b = tmp_path / "b.json"
    _write_mcp_config(cfg_a, {"shared-mcp": {"command": "python", "args": ["-c", "a"], "tools": []}})
    _write_mcp_config(cfg_b, {"shared-mcp": {"command": "python", "args": ["-c", "b"], "tools": []}})

    # Ambiguous without --source or --index -> fails explicitly
    ambig = runner.invoke(
        agent_cli,
        ["approve", "--server", "shared-mcp", "--config", str(cfg_a), "--config", str(cfg_b), "--yes"],
    )
    assert ambig.exit_code != 0
    assert "Multiple matching configs" in ambig.output

    # Explicit selection with --source succeeds
    sel = runner.invoke(
        agent_cli,
        [
            "approve",
            "--server",
            "shared-mcp",
            "--config",
            str(cfg_a),
            "--config",
            str(cfg_b),
            "--source",
            str(cfg_b),
            "--yes",
        ],
    )
    assert sel.exit_code == 0, sel.output

    # Two separate agents reporting identical server name remain distinct in backend inventory
    tok1, csrf = _bootstrap_org_and_token(api_client, "dup@example.com", "Dup Org", "agent-1")
    tok2 = api_client.post(
        "/api/v1/agents/enrollment-tokens",
        json={"name": "agent-2", "ttl_minutes": 15},
        headers={"X-CSRF-Token": csrf},
    ).json()["enrollment_token"]

    e1 = AgentApiClient("http://testserver").enroll(tok1, "agent-1")
    e2 = AgentApiClient("http://testserver").enroll(tok2, "agent-2")
    srv_a = discover_local_servers([cfg_a])[0]
    fp_a = current_server_config_fingerprint(srv_a)

    AgentApiClient("http://testserver", e1["agent_credential"]).submit_inventory(
        [{"name": "shared-mcp", "client": "custom", "transport": "stdio", "config_fingerprint": fp_a, "tools": []}]
    )
    AgentApiClient("http://testserver", e2["agent_credential"]).submit_inventory(
        [{"name": "shared-mcp", "client": "custom", "transport": "stdio", "config_fingerprint": fp_a, "tools": []}]
    )

    all_srvs = api_client.get("/api/v1/inventory/servers").json()["items"]
    assert len(all_srvs) == 2
    assert {s["agent_id"] for s in all_srvs} == {e1["agent_id"], e2["agent_id"]}


def test_offline_buffer_corruption_reconnection_and_agent_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api_client, _ = _make_app_client()
    tok, _ = _bootstrap_org_and_token(api_client, "buf@example.com", "Buf Org", "buf-agent")
    offline_state = {"offline": False}
    _patch_agent_httpx(monkeypatch, api_client, offline_flag=offline_state)
    enrolled = AgentApiClient("http://testserver").enroll(tok, "buf-agent")

    agent_dir = tmp_path / "agent_home"
    cfg_path = agent_dir / "config.json"
    mcp_cfg = tmp_path / "mcp.json"
    _write_mcp_config(
        mcp_cfg,
        {
            "offline-mcp": {
                "command": "python",
                "args": ["-c", "pass"],
                "tools": [{"name": "ping", "description": "Ping", "inputSchema": {"type": "object"}}],
            }
        },
    )
    srv = discover_local_servers([mcp_cfg])[0]
    fp = current_server_config_fingerprint(srv)
    cfg = AgentConfig(
        api_url="http://testserver",
        agent_id=enrolled["agent_id"],
        org_id=enrolled["org_id"],
        agent_name="buf-agent",
        allow_insecure_http=True,
        allow_insecure_file_cred_store=True,
    )
    from mcpscan_agent.config import ApprovedServer

    cfg.approved_servers.append(
        ApprovedServer(
            name="offline-mcp",
            client="custom",
            config_path=str(mcp_cfg),
            transport="stdio",
            command="python",
            args=["-c", "pass"],
            config_fingerprint=fp,
        )
    )
    save_credential_for_config(cfg, enrolled["agent_credential"], cfg_path)

    # Corrupt buffer is quarantined cleanly
    buf_file = agent_dir / "offline_buffer.json"
    buf_file.write_text('{"version": 1, "entries": [], "sha256": "deadbeef"}', encoding="utf-8")
    entries, buf_status = load_offline_buffer(agent_dir)
    assert buf_status == "corrupt_quarantined"
    assert entries == []
    assert list(agent_dir.glob("offline_buffer.corrupt.*.json"))

    # Offline failure buffers payload with valid checksum
    offline_state["offline"] = True
    svc1 = AgentBackgroundService(cfg, cfg_path=cfg_path)
    assert svc1.run_once() == "offline_buffered"
    buffered, status_ok = load_offline_buffer(agent_dir)
    assert status_ok == "ok" and len(buffered) == 1

    # Simulated agent restart + reconnection flushes buffer and updates state
    offline_state["offline"] = False
    reloaded_cfg = load_config(cfg_path)
    svc2 = AgentBackgroundService(reloaded_cfg, cfg_path=cfg_path)
    assert svc2.run_once() == "synced"
    after_buf, after_status = load_offline_buffer(agent_dir)
    assert after_buf == [] and after_status == "empty"
    state = load_agent_state(agent_dir)
    assert state["last_status"] == "synced"
    assert len(api_client.get("/api/v1/inventory/servers").json()["items"]) == 1


def test_revocation_stops_all_future_syncs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api_client, _ = _make_app_client()
    tok, csrf = _bootstrap_org_and_token(api_client, "rev@example.com", "Rev Org", "rev-agent")
    _patch_agent_httpx(monkeypatch, api_client)
    enrolled = AgentApiClient("http://testserver").enroll(tok, "rev-agent")

    agent_dir = tmp_path / "agent_home"
    cfg_path = agent_dir / "config.json"
    cfg = AgentConfig(
        api_url="http://testserver",
        agent_id=enrolled["agent_id"],
        org_id=enrolled["org_id"],
        agent_name="rev-agent",
        allow_insecure_http=True,
        allow_insecure_file_cred_store=True,
    )
    save_credential_for_config(cfg, enrolled["agent_credential"], cfg_path)

    rev_res = api_client.post(
        f"/api/v1/agents/{enrolled['agent_id']}/revoke",
        headers={"X-CSRF-Token": csrf},
    )
    assert rev_res.status_code == 200

    svc = AgentBackgroundService(cfg, cfg_path=cfg_path)
    assert svc.run_once() == "revoked"
    assert svc.revoked is True
    assert load_config(cfg_path).revoked is True

    # Subsequent run_once must refuse without calling network
    called = False

    def _no_call(*args: Any, **kwargs: Any) -> httpx.Response:
        nonlocal called
        called = True
        raise AssertionError("Revoked agent must not make network calls")

    monkeypatch.setattr(httpx.Client, "post", _no_call)
    assert svc.run_once() == "revoked"
    assert called is False


def test_credential_store_unavailable_and_windows_dpapi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        # Verify real Windows DPAPI encryption & decryption
        backend = store_agent_credential(tmp_path / "win_store", "acct1", "super-secret-cred")
        assert backend == "windows-dpapi"
        raw_text = (tmp_path / "win_store" / "credential.dpapi").read_text(encoding="utf-8")
        assert "super-secret-cred" not in raw_text
        assert load_agent_credential(tmp_path / "win_store", "acct1") == "super-secret-cred"

    # Simulate Linux without secret-tool: must fail closed unless opt-in and non-prod
    monkeypatch.setattr(os, "name", "posix")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("shutil.which", lambda _cmd: None)

    with pytest.raises(CredentialStoreUnavailableError):
        store_agent_credential(tmp_path / "linux_store", "acct2", "sec", allow_file_fallback=False)

    with pytest.raises(CredentialStoreUnavailableError):
        store_agent_credential(
            tmp_path / "linux_store",
            "acct2",
            "sec",
            allow_file_fallback=True,
            production_mode=True,
        )

    fb_backend = store_agent_credential(
        tmp_path / "linux_store",
        "acct2",
        "sec",
        allow_file_fallback=True,
        production_mode=False,
    )
    assert fb_backend == "restricted-file-0600"
    assert (
        load_agent_credential(
            tmp_path / "linux_store",
            "acct2",
            allow_file_fallback=True,
            production_mode=False,
        )
        == "sec"
    )


def test_agent_health_and_doctor_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCPSCAN_AGENT_HOME", str(tmp_path / "agent_home"))
    runner = CliRunner()
    from mcpscan_agent.cli import app as agent_cli

    cfg = AgentConfig(agent_id="ag_test", agent_name="diag-agent", allow_insecure_file_cred_store=True)
    save_config(cfg)
    append_offline_buffer([{"name": "s1"}], trigger_scan=False, base_dir=tmp_path / "agent_home")

    health_res = runner.invoke(agent_cli, ["health", "--json"])
    assert health_res.exit_code == 0, health_res.output
    data = json.loads(health_res.output)
    assert data["agent_id"] == "ag_test"
    assert data["offline_buffer_count"] == 1
    assert data["offline_buffer_status"] == "ok"

    doc_res = runner.invoke(agent_cli, ["doctor", "--no-check-api"])
    assert doc_res.exit_code == 0, doc_res.output
    assert "MCPScan Agent Doctor" in doc_res.output
