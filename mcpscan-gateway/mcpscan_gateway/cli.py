"""Typer CLI for the customer-operated MCPScan Security Gateway."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import httpx
import typer
import uvicorn

from mcpscan_gateway import __version__
from mcpscan_gateway.policy import PolicyEngine, PolicyRule
from mcpscan_gateway.proxy import (
    GatewayAuditBuffer,
    MCPGatewayRuntime,
    UpstreamConfig,
    create_gateway_http_app,
    serve_stdio,
)

app = typer.Typer(add_completion=False, help="MCPScan Security Gateway (customer-operated proxy).")


def _load_gateway_config(path: Path) -> tuple[list[UpstreamConfig], PolicyEngine]:
    data = json.loads(path.read_text(encoding="utf-8"))
    upstreams = [UpstreamConfig(**u) for u in data.get("upstreams", [])]
    rules = [PolicyRule(**r) for r in data.get("policies", [])]
    engine = PolicyEngine(
        rules,
        failure_mode=data.get("failure_mode", "fail_closed"),
        allowed_tools={k: set(v) for k, v in data.get("allowed_tools", {}).items()},
        approved_fingerprints=data.get("approved_fingerprints", {}),
    )
    return upstreams, engine


@app.command()
def enroll(
    api_url: Annotated[str, typer.Option(..., "--api-url")],
    token: Annotated[str, typer.Option(..., "--token")],
    name: Annotated[str, typer.Option("customer-gateway", "--name")],
) -> None:
    """Enroll gateway with MCPScan SaaS and print gateway_id + credential."""
    resp = httpx.post(
        f"{api_url.rstrip('/')}/api/v1/gateways/enroll",
        json={"enrollment_token": token, "name": name, "version": __version__},
        timeout=10.0,
    )
    resp.raise_for_status()
    typer.echo(json.dumps(resp.json(), indent=2))


@app.command("serve-http")
def serve_http(
    config: Annotated[Path, typer.Option(..., "--config", "-c")],
    host: Annotated[str, typer.Option("127.0.0.1", "--host")],
    port: Annotated[int, typer.Option(8095, "--port")],
) -> None:
    """Run Streamable HTTP MCP Security Gateway."""
    upstreams, engine = _load_gateway_config(config)
    runtime = MCPGatewayRuntime(
        upstreams=upstreams,
        policy_engine=engine,
        audit_buffer=GatewayAuditBuffer(config.parent / ".gateway-state"),
    )
    uvicorn.run(create_gateway_http_app(runtime), host=host, port=port)


@app.command("serve-stdio")
def serve_stdio_cmd(
    config: Annotated[Path, typer.Option(..., "--config", "-c")],
    server: Annotated[str, typer.Option(..., "--server", "-s")],
) -> None:
    """Run stdio MCP Security Gateway mediating a configured local upstream."""
    upstreams, engine = _load_gateway_config(config)
    runtime = MCPGatewayRuntime(
        upstreams=upstreams,
        policy_engine=engine,
        audit_buffer=GatewayAuditBuffer(config.parent / ".gateway-state"),
    )
    try:
        serve_stdio(runtime, server)
    finally:
        runtime.close()
