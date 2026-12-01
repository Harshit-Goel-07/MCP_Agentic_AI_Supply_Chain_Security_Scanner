"""Typer CLI for the least-privilege MCPScan customer agent."""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
from rich.console import Console
from rich.table import Table

from mcpscan_agent import __version__
from mcpscan_agent.client import AgentApiClient
from mcpscan_agent.config import (
    ApprovedServer,
    clear_credential_for_config,
    compute_runtime_binary_fingerprint,
    default_config_dir,
    default_config_path,
    get_credential_for_config,
    load_config,
    resolve_executable_identity,
    save_config,
    save_credential_for_config,
)
from mcpscan_agent.discovery import (
    ApprovalDriftError,
    build_sanitized_submission,
    build_tombstone_submission,
    build_unreadable_submission,
    current_server_config_fingerprint,
    discover_local_servers,
    enumerate_local_server,
    inspect_approved_server_presence,
    known_client_paths,
    strip_url_credentials,
    verify_server_approval,
)
from mcpscan_agent.secrets import (
    CredentialStoreUnavailableError,
    detect_credential_store_status,
    validate_api_url,
)
from mcpscan_agent.service import (
    AgentBackgroundService,
    load_agent_state,
    load_offline_buffer,
)

app = typer.Typer(add_completion=False, help="MCPScan least-privilege local discovery agent.")
console = Console()


def _mark_revoked(cfg_obj: Any) -> None:
    cfg_obj.revoked = True
    clear_credential_for_config(cfg_obj)
    save_config(cfg_obj)


@app.command()
def discover(
    config_file: Annotated[list[Path] | None, typer.Option("--config", "-c", help="Extra MCP config JSON.")] = None,
) -> None:
    """List local MCP servers in known client configs (read-only; uploads nothing)."""
    servers = discover_local_servers(config_file)
    table = Table(title=f"Discovered Local MCP Servers ({len(servers)})")
    table.add_column("#", justify="right")
    table.add_column("Name")
    table.add_column("Client")
    table.add_column("Transport")
    table.add_column("Source Path")
    for idx, s in enumerate(servers, start=1):
        table.add_row(str(idx), s.name, s.client, s.transport, str(s.config_path))
    console.print(table)


@app.command()
def approve(
    server: Annotated[str, typer.Option(..., "--server", "-s", help="Server name to authorize for inspection.")],
    config_file: Annotated[list[Path] | None, typer.Option("--config", "-c", help="Extra MCP config JSON.")] = None,
    client: Annotated[str | None, typer.Option("--client", help="Filter by MCP client (e.g., cursor, vscode).")] = None,
    source: Annotated[Path | None, typer.Option("--source", help="Exact config file path to select.")] = None,
    index: Annotated[int | None, typer.Option("--index", min=1, help="1-based index when multiple matches exist.")] = None,
    allow_env: Annotated[list[str] | None, typer.Option("--allow-env", help="Explicitly allowed env var names.")] = None,
    allow_private: Annotated[bool, typer.Option("--allow-private", help="Allow private/loopback HTTP endpoints.")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip interactive confirmation prompt.")] = False,
) -> None:
    """Display exact executable/args/endpoint and store an immutable approval fingerprint."""
    cfg = load_config()
    extra = list(config_file or [])
    if source is not None and source not in extra:
        extra.append(source)
    matches = [s for s in discover_local_servers(extra) if s.name == server]
    if client:
        matches = [s for s in matches if s.client == client]
    if source is not None:
        resolved_src = str(source.expanduser().resolve())
        matches = [
            s for s in matches if str(s.config_path.expanduser().resolve()) == resolved_src
        ]

    if not matches:
        console.print(f"[red]Server '{server}' not found in discovered client configs.[/]")
        raise typer.Exit(code=1)

    if len(matches) > 1:
        if index is None:
            table = Table(title=f"Multiple configurations found for '{server}'")
            table.add_column("Index", justify="right")
            table.add_column("Client")
            table.add_column("Transport")
            table.add_column("Command / URL")
            table.add_column("Config Path")
            for idx, m in enumerate(matches, start=1):
                table.add_row(str(idx), m.client, m.transport, m.command or m.url or "-", str(m.config_path))
            console.print(table)
            console.print(
                "[red]Multiple matching configs found. Re-run with --index <N>, --client <name>, or --source <path>.[/]"
            )
            raise typer.Exit(code=1)
        if index > len(matches):
            console.print(f"[red]--index {index} out of range (1..{len(matches)}).[/]")
            raise typer.Exit(code=1)
        target = matches[index - 1]
    else:
        target = matches[0]

    env_keys = sorted(set(allow_env or []))
    exe_resolved = resolve_executable_identity(target.command)
    exe_sha256 = compute_runtime_binary_fingerprint(
        target.command, target.args, config_path=target.config_path
    )
    clean_url = strip_url_credentials(target.url)
    fp = current_server_config_fingerprint(target, allowed_env_keys=env_keys)

    console.print(f"[bold]Review Server Configuration for '{target.name}'[/]")
    console.print(f"  Client:       {target.client}")
    console.print(f"  Source Path:  {target.config_path}")
    console.print(f"  Transport:    {target.transport}")
    console.print(f"  Executable:   {exe_resolved or '-'}")
    console.print(f"  Exec SHA-256: {exe_sha256 or '-'}")
    console.print(f"  Command:      {target.command or '-'}")
    console.print(f"  Arguments:    {target.args}")
    console.print(f"  Endpoint URL: {clean_url or '-'}")
    console.print(f"  Allowed Env:  {env_keys}")
    console.print(f"  Fingerprint:  {fp}")

    if not yes and not typer.confirm("Approve this exact configuration?"):
        console.print("[yellow]Approval canceled.[/]")
        raise typer.Exit(code=1)

    cfg.approved_servers = [
        a
        for a in cfg.approved_servers
        if not (a.name == target.name and a.config_path == str(target.config_path))
    ]
    cfg.approved_servers.append(
        ApprovedServer(
            name=target.name,
            client=target.client,
            config_path=str(target.config_path),
            transport=target.transport,
            executable_resolved=exe_resolved,
            executable_sha256=exe_sha256,
            command=target.command,
            args=target.args,
            url=clean_url,
            allowed_env_keys=env_keys,
            allow_private_network=allow_private,
            config_fingerprint=fp,
        )
    )
    save_config(cfg)
    console.print(f"[green]Approved[/] '{target.name}' (fingerprint={fp[:12]}).")


@app.command("revoke-approval")
def revoke_approval(
    server: Annotated[str | None, typer.Option("--server", "-s", help="Server name to revoke.")] = None,
    source: Annotated[Path | None, typer.Option("--source", help="Revoke only from this config path.")] = None,
    all_servers: Annotated[bool, typer.Option("--all", help="Revoke all approved servers.")] = False,
) -> None:
    """Revoke local inspection approval for one or all MCP servers."""
    cfg = load_config()
    if all_servers:
        count = len(cfg.approved_servers)
        cfg.approved_servers = []
        save_config(cfg)
        console.print(f"[green]Revoked approval[/] for {count} server(s).")
        return
    if not server:
        console.print("[red]Specify --server <name> or --all.[/]")
        raise typer.Exit(code=1)
    before = len(cfg.approved_servers)
    src_str = str(source) if source is not None else None
    cfg.approved_servers = [
        a
        for a in cfg.approved_servers
        if not (a.name == server and (src_str is None or a.config_path == src_str))
    ]
    save_config(cfg)
    console.print(f"[green]Revoked[/] {before - len(cfg.approved_servers)} approval(s) for '{server}'.")


@app.command()
def enroll(
    api_url: str = typer.Option(..., "--api-url", help="MCPScan SaaS base URL (HTTPS required unless local)."),
    token: str = typer.Option(..., "--token", help="Short-lived enrollment token from MCPScan UI/API."),
    name: str = typer.Option("workstation-agent", "--name", help="Human-readable agent name."),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Permit HTTP for local dev."),
    allow_insecure_file_cred_store: bool = typer.Option(
        False,
        "--allow-insecure-file-cred-store",
        help="Opt in to 0600 file credential fallback on headless Linux (disallowed in production).",
    ),
) -> None:
    """Enroll this agent and store its rotating credential in OS-backed secret storage."""
    try:
        validated_url = validate_api_url(api_url, allow_insecure_http=allow_insecure_http)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from exc

    res = AgentApiClient(validated_url).enroll(token, name)
    cfg = load_config()
    cfg.api_url = validated_url
    cfg.agent_id = res["agent_id"]
    cfg.org_id = res["org_id"]
    cfg.agent_name = name
    cfg.allow_insecure_http = allow_insecure_http
    cfg.allow_insecure_file_cred_store = allow_insecure_file_cred_store
    cfg.revoked = False
    try:
        backend = save_credential_for_config(cfg, res["agent_credential"])
    except CredentialStoreUnavailableError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from exc
    console.print(
        f"[green]Enrolled agent[/] {cfg.agent_id} (org={cfg.org_id}, credential_store={backend})."
    )


@app.command()
def heartbeat() -> None:
    """Send an authenticated heartbeat to MCPScan SaaS."""
    cfg = load_config()
    if cfg.revoked:
        console.print("[red]Agent has been revoked. Re-enroll with `mcpscan-agent enroll`.[/]")
        raise typer.Exit(code=1)
    cred = get_credential_for_config(cfg)
    if not cred:
        console.print("[red]Agent is not enrolled. Run `mcpscan-agent enroll` first.[/]")
        raise typer.Exit(code=1)
    try:
        res = AgentApiClient(cfg.api_url, cred).heartbeat(server_count=len(cfg.approved_servers))
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in {401, 403}:
            _mark_revoked(cfg)
            console.print("[red]Agent credential rejected (revoked). Local sync stopped.[/]")
            raise typer.Exit(code=1) from exc
        raise
    console.print(
        f"Heartbeat OK: status={res['status']}, latest_version={res.get('latest_version', __version__)}"
    )


@app.command("rotate-credential")
def rotate_credential() -> None:
    """Rotate the agent's secret credential in OS-backed storage."""
    cfg = load_config()
    if cfg.revoked:
        console.print("[red]Agent has been revoked. Re-enroll with `mcpscan-agent enroll`.[/]")
        raise typer.Exit(code=1)
    cred = get_credential_for_config(cfg)
    if not cred:
        console.print("[red]Agent is not enrolled.[/]")
        raise typer.Exit(code=1)
    res = AgentApiClient(cfg.api_url, cred).rotate_credential()
    try:
        backend = save_credential_for_config(cfg, res["agent_credential"])
    except CredentialStoreUnavailableError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Agent credential rotated[/] (store={backend}).")


@app.command()
def logout() -> None:
    """Delete the locally stored agent credential."""
    cfg = load_config()
    clear_credential_for_config(cfg)
    console.print("[green]Local agent credential removed.[/]")


@app.command()
def sync(
    scan: bool = typer.Option(False, "--scan", help="Trigger security assessment after upload."),
) -> None:
    """Enumerate approved servers, report tombstones/unreadable configs, and upload metadata."""
    cfg = load_config()
    if cfg.revoked:
        console.print("[red]Agent has been revoked. All synchronization is stopped.[/]")
        raise typer.Exit(code=1)
    cred = get_credential_for_config(cfg)
    if not cred:
        console.print("[red]Agent is not enrolled. Run `mcpscan-agent enroll` first.[/]")
        raise typer.Exit(code=1)
    if not cfg.approved_servers:
        console.print("[yellow]No approved servers configured. Run `mcpscan-agent approve --server <name>` first.[/]")
        raise typer.Exit(code=1)

    submissions: list[dict[str, Any]] = []
    removed_count = 0
    unreadable_count = 0
    for approved in cfg.approved_servers:
        presence = inspect_approved_server_presence(approved)
        if presence.status == "removed":
            submissions.append(build_tombstone_submission(approved, presence.reason))
            removed_count += 1
            continue
        if presence.status == "unreadable":
            submissions.append(build_unreadable_submission(approved, presence.reason))
            unreadable_count += 1
            continue
        srv = presence.server
        if srv is None:
            continue
        try:
            proto, tools, errs = enumerate_local_server(srv, approved=approved)
        except ApprovalDriftError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(code=1) from exc
        submissions.append(
            build_sanitized_submission(
                srv, protocol_version=proto, tools=tools, errors=errs, approved=approved
            )
        )

    try:
        res = AgentApiClient(cfg.api_url, cred).submit_inventory(submissions, trigger_scan=scan)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in {401, 403}:
            _mark_revoked(cfg)
            console.print("[red]Agent credential rejected (revoked). Local sync stopped.[/]")
            raise typer.Exit(code=1) from exc
        raise

    console.print(
        f"[green]Synced[/] {res.get('servers_processed', 0)} server(s) "
        f"(tombstones={removed_count}, unreadable={unreadable_count}), "
        f"added={res.get('tools_added', 0)}, modified={res.get('tools_modified', 0)}, "
        f"removed={res.get('tools_removed', 0)}."
    )


@app.command()
def run(
    interval: float = typer.Option(60.0, "--interval", min=5.0, help="Seconds between discovery cycles."),
    scan: bool = typer.Option(False, "--scan", help="Trigger security assessment after sync."),
) -> None:
    """Run opt-in continuous background agent service (inspects only approved servers)."""
    cfg = load_config()
    if cfg.revoked:
        console.print("[red]Agent has been revoked. Re-enroll before starting the service.[/]")
        raise typer.Exit(code=1)
    if not get_credential_for_config(cfg):
        console.print("[red]Agent is not enrolled. Run `mcpscan-agent enroll` first.[/]")
        raise typer.Exit(code=1)
    console.print(f"Starting MCPScan Agent service (interval={interval}s, approved={len(cfg.approved_servers)})...")
    AgentBackgroundService(cfg, interval_seconds=interval, trigger_scan=scan).run_forever()


@app.command()
def status() -> None:
    """Show local agent enrollment, credential backend, and approved server status."""
    cfg = load_config()
    has_cred = bool(get_credential_for_config(cfg))
    console.print(
        f"Agent v{__version__} | enrolled={has_cred} | revoked={cfg.revoked} "
        f"| backend={cfg.credential_backend or 'none'} | id={cfg.agent_id} | approved={len(cfg.approved_servers)}"
    )


@app.command()
def health(
    as_json: bool = typer.Option(False, "--json", help="Output JSON health report."),
    strict: bool = typer.Option(False, "--strict", help="Exit non-zero if agent is unhealthy or revoked."),
) -> None:
    """Report local agent health, credential store status, buffer state, and server presence."""
    cfg = load_config()
    base_dir = default_config_dir()
    cred_store = detect_credential_store_status()
    has_cred = bool(get_credential_for_config(cfg))
    buf_items, buf_status = load_offline_buffer(base_dir)
    last_state = load_agent_state(base_dir)

    presence_summary = {"present": 0, "removed": 0, "unreadable": 0, "drift": 0}
    for approved in cfg.approved_servers:
        chk = inspect_approved_server_presence(approved)
        if chk.status == "present" and chk.server is not None:
            try:
                verify_server_approval(chk.server, approved)
                presence_summary["present"] += 1
            except ApprovalDriftError:
                presence_summary["drift"] += 1
        elif chk.status == "removed":
            presence_summary["removed"] += 1
        else:
            presence_summary["unreadable"] += 1

    healthy = has_cred and not cfg.revoked and buf_status != "corrupt_quarantined"
    report = {
        "agent_version": __version__,
        "agent_id": cfg.agent_id,
        "enrolled": has_cred,
        "revoked": cfg.revoked,
        "healthy": healthy,
        "credential_store": cred_store,
        "configured_backend": cfg.credential_backend,
        "offline_buffer_count": len(buf_items),
        "offline_buffer_status": buf_status,
        "approved_servers": len(cfg.approved_servers),
        "server_presence": presence_summary,
        "last_sync_state": last_state,
    }
    if as_json:
        typer.echo(json.dumps(report, indent=2))
    else:
        console.print(
            f"Health: {'OK' if healthy else 'DEGRADED'} | enrolled={has_cred} | revoked={cfg.revoked} "
            f"| buffer={len(buf_items)} ({buf_status}) | servers={presence_summary}"
        )
    if strict and not healthy:
        raise typer.Exit(code=1)


@app.command()
def doctor(
    check_api: bool = typer.Option(True, "--check-api/--no-check-api", help="Probe API /healthz endpoint."),
) -> None:
    """Run comprehensive local diagnostics for troubleshooting agent and inventory issues."""
    cfg = load_config()
    cfg_path = default_config_path()
    base_dir = cfg_path.parent
    cred_store = detect_credential_store_status()
    has_cred = bool(get_credential_for_config(cfg))
    buf_items, buf_status = load_offline_buffer(base_dir)

    console.print(f"[bold]MCPScan Agent Doctor v{__version__}[/]")
    console.print(f"  Platform:         {platform.system()} {platform.release()} ({sys.version.split()[0]})")
    console.print(f"  Config Path:      {cfg_path} (exists={cfg_path.is_file()})")
    console.print(f"  Credential Store: {cred_store['backend']} (available={cred_store['secure_store_available']})")
    console.print(f"  Enrolled:         {has_cred} | Revoked: {cfg.revoked}")
    console.print(f"  Client Configs:   {len(known_client_paths())} detected")
    console.print(f"  Offline Buffer:   {len(buf_items)} entry(s), status={buf_status}")

    if check_api and cfg.api_url:
        try:
            resp = httpx.get(f"{cfg.api_url.rstrip('/')}/healthz", timeout=5.0)
            console.print(f"  API /healthz:     HTTP {resp.status_code}")
        except httpx.HTTPError as exc:
            console.print(f"  API /healthz:     [yellow]unreachable ({type(exc).__name__})[/]")

    if cfg.approved_servers:
        table = Table(title="Approved Server Diagnostics")
        table.add_column("Server")
        table.add_column("Presence")
        table.add_column("Approval")
        table.add_column("Executable")
        for approved in cfg.approved_servers:
            chk = inspect_approved_server_presence(approved)
            approval_state = "-"
            if chk.status == "present" and chk.server is not None:
                try:
                    verify_server_approval(chk.server, approved)
                    approval_state = "valid"
                except ApprovalDriftError:
                    approval_state = "DRIFT"
            table.add_row(
                approved.name,
                chk.status if not chk.reason else f"{chk.status} ({chk.reason})",
                approval_state,
                approved.executable_resolved or "-",
            )
        console.print(table)
