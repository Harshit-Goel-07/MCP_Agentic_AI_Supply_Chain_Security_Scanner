"""Read-only MCP client discovery, drift verification, hardened enumeration, and secret stripping."""

from __future__ import annotations

import hashlib
import json
import os
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from mcpscan_agent import __version__
from mcpscan_agent.config import (
    ApprovedServer,
    compute_runtime_binary_fingerprint,
    compute_server_config_fingerprint,
)


class ApprovalDriftError(PermissionError):
    """Raised when a local MCP server config changed after user approval."""


@dataclass(frozen=True)
class DiscoveredClientServer:
    """Local representation of a configured MCP server (never uploaded verbatim)."""

    name: str
    client: str
    config_path: Path
    transport: str
    command: str | None
    args: list[str]
    env: dict[str, str]
    url: str | None
    inline_tools: list[dict[str, Any]]


def known_client_paths() -> list[tuple[str, Path]]:
    """Return read-only candidate MCP client config locations across Windows, macOS, and Linux."""
    home = Path(os.path.expanduser("~"))
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
    candidates = [
        ("claude-desktop", appdata / "Claude" / "claude_desktop_config.json"),
        ("claude-desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
        ("claude-desktop", xdg_cfg / "Claude" / "claude_desktop_config.json"),
        ("cursor", home / ".cursor" / "mcp.json"),
        ("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ("vscode", home / ".vscode" / "mcp.json"),
        ("vscode", appdata / "Code" / "User" / "mcp.json"),
        ("vscode", xdg_cfg / "Code" / "User" / "mcp.json"),
    ]
    seen: set[Path] = set()
    existing: list[tuple[str, Path]] = []
    for client, p in candidates:
        resolved = p.expanduser()
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            existing.append((client, resolved))
    return existing


def parse_client_config(client: str, path: Path) -> list[DiscoveredClientServer]:
    """Read-only parse of a client JSON config file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    servers_map = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers_map, dict):
        return []
    out: list[DiscoveredClientServer] = []
    for name, raw in servers_map.items():
        if not isinstance(raw, dict):
            continue
        cmd = raw.get("command")
        args = [str(a) for a in raw.get("args", [])] if isinstance(raw.get("args"), list) else []
        env = (
            {str(k): str(v) for k, v in raw.get("env", {}).items()}
            if isinstance(raw.get("env"), dict)
            else {}
        )
        raw_url = raw.get("url")
        url_str = str(raw_url).strip() if isinstance(raw_url, str) and raw_url.strip() else None
        if cmd:
            transport = "stdio"
        elif url_str and url_str.lower().startswith("http"):
            transport = "sse" if "sse" in url_str.lower() else "http"
        else:
            transport = "unknown"
        inline = (
            [t for t in raw.get("tools", []) if isinstance(t, dict)]
            if isinstance(raw.get("tools"), list)
            else []
        )
        out.append(
            DiscoveredClientServer(
                name=str(name),
                client=client,
                config_path=path,
                transport=transport,
                command=str(cmd) if cmd else None,
                args=args,
                env=env,
                url=url_str,
                inline_tools=inline,
            )
        )
    return out


def discover_local_servers(extra_paths: list[Path] | None = None) -> list[DiscoveredClientServer]:
    """List servers from known client locations and optional user-specified config files."""
    found: list[DiscoveredClientServer] = []
    for client, path in known_client_paths():
        found.extend(parse_client_config(client, path))
    for p in extra_paths or []:
        if p.is_file():
            found.extend(parse_client_config("custom", p))
    return found


def tool_fingerprint_v2(
    *,
    name: str,
    title: str | None = None,
    description: str = "",
    input_schema: dict[str, Any] | None = None,
    output_schema: dict[str, Any] | None = None,
    annotations: dict[str, Any] | None = None,
) -> str:
    """Versioned canonical v2 fingerprint covering all security-relevant MCP tool metadata."""
    ann = annotations or {}
    normalized_annotations = {
        "readOnlyHint": ann.get("readOnlyHint"),
        "destructiveHint": ann.get("destructiveHint"),
        "idempotentHint": ann.get("idempotentHint"),
        "openWorldHint": ann.get("openWorldHint"),
        **{
            k: v
            for k, v in sorted(ann.items())
            if k not in {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
        },
    }
    payload = json.dumps(
        {
            "v": 2,
            "name": name.strip(),
            "title": (title or "").strip(),
            "description": " ".join(description.split()),
            "input_schema": input_schema or {},
            "output_schema": output_schema or {},
            "annotations": normalized_annotations,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def strip_url_credentials(url: str | None) -> str | None:
    """Remove any embedded username/password/query-token from a URL before upload."""
    if not url:
        return None
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme, netloc, parts.path or "/", "", ""))


def current_server_config_fingerprint(
    srv: DiscoveredClientServer,
    *,
    allowed_env_keys: list[str] | None = None,
) -> str:
    """Compute immutable config fingerprint for drift verification."""
    return compute_server_config_fingerprint(
        name=srv.name,
        transport=srv.transport,
        command=srv.command,
        args=srv.args,
        endpoint_url=strip_url_credentials(srv.url),
        allowed_env_keys=allowed_env_keys or [],
        config_path=srv.config_path,
    )


@dataclass(frozen=True)
class ServerPresenceCheck:
    """Result of checking an approved server's local config file."""

    status: Literal["present", "removed", "unreadable"]
    server: DiscoveredClientServer | None = None
    reason: str = ""


def inspect_approved_server_presence(approved: ApprovedServer) -> ServerPresenceCheck:
    """Distinguish actual config removal from temporary unreadable/corrupt config files."""
    cfg_path = Path(approved.config_path)
    if not cfg_path.exists():
        return ServerPresenceCheck(status="removed", reason="config_file_missing")
    if not cfg_path.is_file():
        return ServerPresenceCheck(status="unreadable", reason="config_path_not_a_file")
    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return ServerPresenceCheck(
            status="unreadable",
            reason=f"config_unreadable:{type(exc).__name__}",
        )
    if not isinstance(data, dict):
        return ServerPresenceCheck(status="unreadable", reason="config_unreadable:non_object_json")

    parsed = parse_client_config(approved.client, cfg_path)
    for srv in parsed:
        if srv.name == approved.name:
            return ServerPresenceCheck(status="present", server=srv)

    return ServerPresenceCheck(status="removed", reason="server_removed_from_config")


def verify_server_approval(srv: DiscoveredClientServer, approved: ApprovedServer) -> None:
    """Verify the live server config and executable/script SHA-256 match the approved state."""
    live_fp = current_server_config_fingerprint(srv, allowed_env_keys=approved.allowed_env_keys)
    if not approved.config_fingerprint or live_fp != approved.config_fingerprint:
        raise ApprovalDriftError(
            f"Approval drift detected for server '{srv.name}': configuration changed since approval. "
            "Run `mcpscan-agent approve` again to review and re-authorize."
        )
    if approved.executable_sha256:
        live_bin_fp = compute_runtime_binary_fingerprint(
            srv.command, srv.args, config_path=srv.config_path
        )
        if live_bin_fp != approved.executable_sha256:
            raise ApprovalDriftError(
                f"Executable or script binary changed for server '{srv.name}' since approval. "
                "Run `mcpscan-agent approve` again to review and re-authorize."
            )


def _format_tool_entry(raw_name: str, raw_title: str | None, raw_desc: str, schema: dict[str, Any], out_schema: dict[str, Any], ann: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "name": raw_name,
        "title": raw_title,
        "description": raw_desc,
        "input_schema": schema,
        "output_schema": out_schema,
        "annotations": ann,
        "fingerprint_version": 2,
        "fingerprint": tool_fingerprint_v2(
            name=raw_name,
            title=raw_title,
            description=raw_desc,
            input_schema=schema,
            output_schema=out_schema,
            annotations=ann,
        ),
    }


def enumerate_local_server(
    srv: DiscoveredClientServer,
    *,
    approved: ApprovedServer | None = None,
    timeout: float = 8.0,
    max_pages: int = 50,
    allow_private_network: bool | None = None,
) -> tuple[str | None, list[dict[str, Any]], list[str]]:
    """Enumerate tools from an approved local server using hardened connector guards.

    Enforces approval drift check if *approved* is provided, minimal subprocess env,
    process-tree cleanup, and SSRF/redirect blocking on HTTP/SSE transports.
    """
    if approved is not None:
        verify_server_approval(srv, approved)

    if srv.inline_tools:
        sanitized = []
        for t in srv.inline_tools:
            t_name = str(t.get("name", "unnamed"))
            t_title = str(t["title"]) if isinstance(t.get("title"), str) else None
            t_desc = str(t.get("description") or "")
            t_in = t.get("inputSchema") or t.get("input_schema") or {}
            t_out = t.get("outputSchema") or t.get("output_schema") or {}
            t_ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
            sanitized.append(
                _format_tool_entry(
                    t_name,
                    t_title,
                    t_desc,
                    t_in if isinstance(t_in, dict) else {},
                    t_out if isinstance(t_out, dict) else {},
                    t_ann,
                )
            )
        return None, sanitized, []

    effective_allow_private = (
        allow_private_network
        if allow_private_network is not None
        else (approved.allow_private_network if approved is not None else False)
    )
    allowed_env = approved.allowed_env_keys if approved is not None else []

    # Reuse the hardened main connector when mcpscan is installed
    try:
        from mcpscan.connector import MCPConnectorError, discover_server_tools
        from mcpscan.models import ServerModel, Transport

        try:
            transport_enum = Transport(srv.transport)
        except ValueError:
            transport_enum = Transport.UNKNOWN

        model = ServerModel(
            name=srv.name,
            transport=transport_enum,
            url=srv.url,
            command=srv.command,
            args=srv.args,
            env=srv.env,
        )
        res = discover_server_tools(
            model,
            timeout=timeout,
            max_pages=max_pages,
            allow_private_network=effective_allow_private,
            allowed_env_keys=allowed_env,
        )
        tools = [
            _format_tool_entry(
                t.name,
                t.title,
                t.description,
                t.input_schema,
                t.output_schema,
                t.annotations,
            )
            for t in res.tools
        ]
        return res.protocol_version, tools, res.errors
    except MCPConnectorError as exc:
        return None, [], [f"{exc.code}: {exc}"]
    except ImportError:
        # Standalone fallback (minimal env + SSRF guard) when mcpscan core isn't installed
        return _standalone_enumerate(
            srv,
            timeout=timeout,
            max_pages=max_pages,
            allow_private_network=effective_allow_private,
            allowed_env_keys=allowed_env,
        )


def _standalone_enumerate(
    srv: DiscoveredClientServer,
    *,
    timeout: float,
    max_pages: int,
    allow_private_network: bool,
    allowed_env_keys: list[str],
) -> tuple[str | None, list[dict[str, Any]], list[str]]:
    import ipaddress
    import shutil
    import subprocess
    import sys

    import httpx

    if srv.transport == "stdio" and srv.command:
        tokens = srv.command.split()
        cmd0 = sys.executable if tokens[0] in ("python", "python3", "python.exe") else (shutil.which(tokens[0]) or tokens[0])
        parts = [cmd0, *(srv.args if srv.args else tokens[1:])]
        safe_env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "TEMP", "TMP", "PATHEXT") if k in os.environ}
        for k in allowed_env_keys:
            if k in srv.env:
                safe_env[k] = srv.env[k]
        proc = subprocess.Popen(
            parts,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            env=safe_env,
        )
        try:
            assert proc.stdin and proc.stdout
            proc.stdin.write(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "mcpscan-agent", "version": __version__},
                        },
                    }
                )
                + "\n"
            )
            proc.stdin.flush()
            init_line = proc.stdout.readline()
            init_res = json.loads(init_line).get("result", {})
            proto = str(init_res.get("protocolVersion") or "") or None
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
            proc.stdin.flush()
            res = json.loads(proc.stdout.readline()).get("result", {})
            tools = [
                _format_tool_entry(
                    str(item["name"]),
                    str(item["title"]) if isinstance(item.get("title"), str) else None,
                    str(item.get("description") or ""),
                    item.get("inputSchema") or {},
                    item.get("outputSchema") or {},
                    item.get("annotations") if isinstance(item.get("annotations"), dict) else {},
                )
                for item in res.get("tools", [])
                if isinstance(item, dict) and item.get("name")
            ]
            return proto, tools, []
        except Exception as exc:
            return None, [], [str(exc)]
        finally:
            proc.kill()

    if srv.transport in {"http", "sse"} and srv.url:
        parsed = urlsplit(srv.url)
        if parsed.scheme.lower() not in {"http", "https"} or parsed.username or parsed.password or not parsed.hostname:
            return None, [], ["ssrf_blocked: Invalid MCP server URL."]
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
            ips = [str(i[4][0]).split("%")[0] for i in infos]
            if not allow_private_network:
                for ip_str in ips:
                    addr = ipaddress.ip_address(ip_str)
                    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                        return None, [], [f"ssrf_blocked: Disallowed private IP {ip_str}."]
        except Exception as exc:
            return None, [], [f"ssrf_blocked: {exc}"]

        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            r1 = client.post(
                srv.url,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "mcpscan-agent", "version": __version__},
                    },
                },
            )
            if 300 <= r1.status_code < 400:
                return None, [], ["ssrf_blocked: Redirects are forbidden."]
            r1.raise_for_status()
            proto = str(r1.json().get("result", {}).get("protocolVersion") or "") or None
            r2 = client.post(srv.url, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            r2.raise_for_status()
            res = r2.json().get("result", {})
            tools = [
                _format_tool_entry(
                    str(item["name"]),
                    str(item["title"]) if isinstance(item.get("title"), str) else None,
                    str(item.get("description") or ""),
                    item.get("inputSchema") or {},
                    item.get("outputSchema") or {},
                    item.get("annotations") if isinstance(item.get("annotations"), dict) else {},
                )
                for item in res.get("tools", [])
                if isinstance(item, dict) and item.get("name")
            ]
            return proto, tools, []

    return None, [], [f"Unsupported transport '{srv.transport}'."]


def build_sanitized_submission(
    srv: DiscoveredClientServer,
    *,
    protocol_version: str | None,
    tools: list[dict[str, Any]],
    errors: list[str],
    approved: ApprovedServer | None = None,
    lifecycle_state: Literal["active", "removed", "unreadable"] = "active",
) -> dict[str, Any]:
    """Build upload-safe inventory payload (strictly excludes env, credentials, and raw args)."""
    clean_url = strip_url_credentials(srv.url)
    cfg_fp = (
        approved.config_fingerprint
        if approved is not None and approved.config_fingerprint
        else current_server_config_fingerprint(srv)
    )
    return {
        "name": srv.name,
        "client": srv.client,
        "transport": srv.transport,
        "endpoint_url": clean_url,
        "protocol_version": protocol_version,
        "config_fingerprint": cfg_fp,
        "lifecycle_state": lifecycle_state,
        "tools": tools,
        "errors": errors,
    }


def build_tombstone_submission(approved: ApprovedServer, reason: str) -> dict[str, Any]:
    """Build explicit removal tombstone payload for a missing approved server."""
    return {
        "name": approved.name,
        "client": approved.client,
        "transport": approved.transport,
        "endpoint_url": strip_url_credentials(approved.url),
        "protocol_version": None,
        "config_fingerprint": approved.config_fingerprint,
        "lifecycle_state": "removed",
        "tools": [],
        "errors": [reason] if reason else ["server_removed"],
    }


def build_unreadable_submission(approved: ApprovedServer, reason: str) -> dict[str, Any]:
    """Build telemetry payload when an approved server config is temporarily unreadable."""
    return {
        "name": approved.name,
        "client": approved.client,
        "transport": approved.transport,
        "endpoint_url": strip_url_credentials(approved.url),
        "protocol_version": None,
        "config_fingerprint": approved.config_fingerprint,
        "lifecycle_state": "unreadable",
        "tools": [],
        "errors": [reason] if reason else ["config_unreadable"],
    }
