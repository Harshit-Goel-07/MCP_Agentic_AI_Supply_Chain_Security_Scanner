"""Protocol-aware MCP client connector (stdio, Streamable HTTP, and Legacy SSE).

Supports protocol version negotiation, ``tools/list`` ``nextCursor`` pagination, bounded
response sizes and quotas, SSRF/DNS-rebinding protection, and credential-safe error reporting.
Strictly read-only metadata discovery: never executes ``tools/call``.
"""

from __future__ import annotations

import json
import queue
import shutil
import sys
import threading
import time
from collections.abc import Iterable, Mapping
from typing import Any

import httpx
from pydantic import BaseModel, Field

from mcpscan.connector.subprocess_guard import (
    GuardedStdioSession,
    build_minimal_env,
)
from mcpscan.connector.url_guard import (
    SSRFError,
    scrub_secrets_from_text,
    validate_and_resolve_url,
    validate_same_origin,
)
from mcpscan.models import ServerModel, ToolModel, Transport
from mcpscan.version import __version__

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2025-03-26",
    "2024-11-05",
    "2024-10-07",
)

DEFAULT_MAX_RESPONSE_BYTES = 2_097_152  # 2 MiB
DEFAULT_MAX_PAGES = 50
DEFAULT_MAX_TOOLS = 1000


class MCPConnectorError(RuntimeError):
    """Structured error raised during live MCP metadata discovery."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class DiscoveryResult(BaseModel):
    """Result of a read-only MCP capability/tool discovery session."""

    server_name: str
    transport: Transport
    protocol_version: str | None = None
    server_info: dict[str, Any] = Field(default_factory=dict)
    tools: list[ToolModel] = Field(default_factory=list)
    pages_fetched: int = 0
    errors: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0
    execution_audit: dict[str, Any] | None = None


def _resolve_command(cmd: str) -> str:
    """Resolve executable on PATH (especially on Windows with .cmd / .exe)."""
    if cmd in ("python", "python3", "python.exe"):
        return sys.executable
    which = shutil.which(cmd)
    return which if which else cmd


def _build_initialize_request(req_id: int, preferred_version: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "initialize",
        "params": {
            "protocolVersion": preferred_version,
            "capabilities": {},
            "clientInfo": {"name": "mcpscan", "version": __version__},
        },
    }


def _parse_tools_from_result(
    server_name: str,
    result: dict[str, Any],
    *,
    max_tools: int,
    current_count: int,
) -> tuple[list[ToolModel], str | None]:
    raw_tools = result.get("tools")
    if not isinstance(raw_tools, list):
        raise MCPConnectorError("malformed_response", "tools/list result missing 'tools' list.")

    parsed: list[ToolModel] = []
    for item in raw_tools:
        if not isinstance(item, dict):
            raise MCPConnectorError("malformed_response", "Tool entry must be a JSON object.")
        if current_count + len(parsed) >= max_tools:
            raise MCPConnectorError(
                "quota_exceeded",
                f"Tool count exceeds maximum allowed quota of {max_tools}.",
            )
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise MCPConnectorError("malformed_response", "Tool entry missing valid 'name'.")
        schema = item.get("inputSchema")
        if schema is None:
            schema = item.get("input_schema")
        if schema is None:
            schema = {}
        if not isinstance(schema, dict):
            raise MCPConnectorError("malformed_response", f"Tool '{name}' has invalid inputSchema.")
        annotations = item.get("annotations")
        if annotations is not None and not isinstance(annotations, dict):
            annotations = {}
        output_schema = item.get("outputSchema") or item.get("output_schema") or {}
        if not isinstance(output_schema, dict):
            output_schema = {}
        title_val = item.get("title")
        parsed.append(
            ToolModel(
                server=server_name,
                name=name,
                title=str(title_val) if isinstance(title_val, str) and title_val.strip() else None,
                description=str(item.get("description") or ""),
                input_schema=schema,
                output_schema=output_schema,
                annotations=annotations or {},
            )
        )

    next_cursor = result.get("nextCursor")
    if next_cursor is not None and not isinstance(next_cursor, str):
        raise MCPConnectorError("malformed_response", "Invalid 'nextCursor' type in tools/list.")
    return parsed, next_cursor or None


def _validate_jsonrpc_response(msg: Any, expected_id: int) -> dict[str, Any]:
    if not isinstance(msg, dict):
        raise MCPConnectorError("malformed_response", "JSON-RPC response must be an object.")
    if msg.get("jsonrpc") not in (None, "2.0"):
        raise MCPConnectorError("malformed_response", "Unexpected JSON-RPC version.")
    if "error" in msg and msg["error"] is not None:
        err = msg["error"]
        if isinstance(err, dict):
            code = err.get("code", "unknown")
            text = err.get("message", "Protocol error")
            raise MCPConnectorError("protocol_error", f"MCP error ({code}): {text}")
        raise MCPConnectorError("protocol_error", f"MCP error: {err}")
    result = msg.get("result")
    if not isinstance(result, dict):
        raise MCPConnectorError(
            "malformed_response",
            f"JSON-RPC response for id={expected_id} missing 'result' object.",
        )
    return result


def _extract_negotiated_version(init_result: dict[str, Any]) -> str:
    version = init_result.get("protocolVersion")
    if not isinstance(version, str) or not version.strip():
        raise MCPConnectorError(
            "protocol_error",
            "Server initialize response missing 'protocolVersion'.",
        )
    if version not in SUPPORTED_PROTOCOL_VERSIONS:
        raise MCPConnectorError(
            "protocol_error",
            f"Unsupported negotiated MCP protocolVersion '{version}'.",
        )
    return version


def _discover_stdio(
    server: ServerModel,
    *,
    timeout: float,
    max_response_bytes: int,
    max_pages: int,
    max_tools: int,
    allowed_env_keys: Iterable[str] = (),
) -> DiscoveryResult:
    t0 = time.perf_counter()
    if not server.command:
        return DiscoveryResult(server_name=server.name, transport=Transport.STDIO)

    if server.args:
        base_cmd = server.command.split()[0]
        parts = [_resolve_command(base_cmd), *server.args]
    else:
        cmd_tokens = server.command.split()
        if not cmd_tokens:
            return DiscoveryResult(server_name=server.name, transport=Transport.STDIO)
        parts = [_resolve_command(cmd_tokens[0]), *cmd_tokens[1:]]

    env = build_minimal_env(server.env, allowed_env_keys=allowed_env_keys)

    try:
        session = GuardedStdioSession(parts, env=env)
    except OSError as exc:
        raise MCPConnectorError("connection_error", f"Failed to start stdio server: {exc}") from exc

    def _send(payload: dict[str, Any]) -> None:
        if session.proc.stdin is None:
            raise MCPConnectorError("connection_error", "Stdio stdin unavailable.")
        try:
            session.proc.stdin.write(json.dumps(payload) + "\n")
            session.proc.stdin.flush()
        except OSError as exc:
            raise MCPConnectorError("connection_error", f"Broken pipe writing to server: {exc}") from exc

    def _recv(target_id: int) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                session.timed_out = True
                raise MCPConnectorError("timeout", f"Timed out waiting for response id={target_id}.")
            try:
                raw_line = session.stdout_queue.get(timeout=remaining)
            except queue.Empty as exc:
                session.timed_out = True
                raise MCPConnectorError(
                    "timeout", f"Timed out waiting for response id={target_id}."
                ) from exc
            if raw_line is None:
                raise MCPConnectorError("connection_error", "Stdio server closed stdout unexpectedly.")
            if len(raw_line.encode("utf-8", errors="replace")) > max_response_bytes:
                raise MCPConnectorError("response_too_large", "Stdio JSON-RPC response exceeded limit.")
            stripped = raw_line.strip()
            if not stripped:
                continue
            if not stripped.startswith("{"):
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise MCPConnectorError("malformed_response", f"Invalid JSON from server: {exc}") from exc
            if isinstance(msg, dict) and msg.get("id") == target_id:
                return _validate_jsonrpc_response(msg, target_id)

    try:
        _send(_build_initialize_request(1, SUPPORTED_PROTOCOL_VERSIONS[0]))
        init_res = _recv(1)
        protocol_version = _extract_negotiated_version(init_res)
        server_info = init_res.get("serverInfo") if isinstance(init_res.get("serverInfo"), dict) else {}

        _send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        tools: list[ToolModel] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        pages = 0
        req_id = 2

        while True:
            pages += 1
            if pages > max_pages:
                raise MCPConnectorError("quota_exceeded", f"Exceeded max pagination pages ({max_pages}).")
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            _send({"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params})
            page_res = _recv(req_id)
            req_id += 1
            batch, next_cursor = _parse_tools_from_result(
                server.name,
                page_res,
                max_tools=max_tools,
                current_count=len(tools),
            )
            tools.extend(batch)
            if not next_cursor:
                break
            if next_cursor in seen_cursors:
                raise MCPConnectorError("protocol_error", "Pagination cursor loop detected.")
            seen_cursors.add(next_cursor)
            cursor = next_cursor

        audit = session.close()
        return DiscoveryResult(
            server_name=server.name,
            transport=Transport.STDIO,
            protocol_version=protocol_version,
            server_info=server_info,
            tools=tools,
            pages_fetched=pages,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            execution_audit=audit.__dict__,
        )
    finally:
        if not session.process_tree_terminated:
            session.close()


def _read_bounded_bytes(resp: httpx.Response, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise MCPConnectorError(
                "response_too_large",
                f"HTTP response exceeded maximum size of {max_bytes} bytes.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_sse_jsonrpc(body_text: str, target_id: int) -> dict[str, Any]:
    for block in body_text.replace("\r\n", "\n").split("\n\n"):
        data_lines = [
            line[5:].lstrip()
            for line in block.splitlines()
            if line.startswith("data:")
        ]
        if not data_lines:
            continue
        payload = "\n".join(data_lines).strip()
        if not payload:
            continue
        try:
            msg = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise MCPConnectorError("malformed_response", f"Invalid SSE JSON payload: {exc}") from exc
        if isinstance(msg, dict) and msg.get("id") == target_id:
            return _validate_jsonrpc_response(msg, target_id)
    raise MCPConnectorError("malformed_response", f"SSE response missing id={target_id}.")


def _discover_streamable_http(
    server: ServerModel,
    *,
    timeout: float,
    max_response_bytes: int,
    max_pages: int,
    max_tools: int,
    auth_headers: Mapping[str, str] | None,
    allow_private_network: bool,
) -> DiscoveryResult:
    t0 = time.perf_counter()
    if not server.url:
        raise MCPConnectorError("connection_error", "HTTP transport requires server.url.")

    try:
        endpoint = validate_and_resolve_url(
            server.url, allow_private_network=allow_private_network
        )
    except SSRFError as exc:
        raise MCPConnectorError("ssrf_blocked", str(exc)) from exc

    base_headers: dict[str, str] = {
        "Host": endpoint.host_header,
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if auth_headers:
        base_headers.update(auth_headers)

    extensions = {"sni_hostname": endpoint.host} if endpoint.scheme == "https" else {}
    session_id: str | None = None

    def _post(
        client: httpx.Client,
        payload: dict[str, Any],
        *,
        expect_id: int | None,
    ) -> dict[str, Any] | None:
        nonlocal session_id
        headers = dict(base_headers)
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        try:
            with client.stream(
                "POST",
                endpoint.pinned_url,
                headers=headers,
                json=payload,
                extensions=extensions,
            ) as resp:
                if 300 <= resp.status_code < 400:
                    raise MCPConnectorError(
                        "ssrf_blocked",
                        f"HTTP redirect ({resp.status_code}) blocked to prevent redirect-based SSRF.",
                    )
                if resp.status_code >= 400:
                    raise MCPConnectorError(
                        "connection_error",
                        f"MCP HTTP server returned status {resp.status_code}.",
                    )
                if "mcp-session-id" in resp.headers:
                    session_id = resp.headers["mcp-session-id"]
                if expect_id is None:
                    return None
                raw_bytes = _read_bounded_bytes(resp, max_response_bytes)
                ctype = resp.headers.get("content-type", "").lower()
                text = raw_bytes.decode("utf-8", errors="replace")
                if "text/event-stream" in ctype:
                    return _parse_sse_jsonrpc(text, expect_id)
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise MCPConnectorError(
                        "malformed_response", f"Invalid JSON from HTTP MCP server: {exc}"
                    ) from exc
                if isinstance(msg, list):
                    for item in msg:
                        if isinstance(item, dict) and item.get("id") == expect_id:
                            return _validate_jsonrpc_response(item, expect_id)
                    raise MCPConnectorError(
                        "malformed_response",
                        f"Batch JSON-RPC response missing id={expect_id}.",
                    )
                return _validate_jsonrpc_response(msg, expect_id)
        except httpx.TimeoutException as exc:
            raise MCPConnectorError(
                "timeout", scrub_secrets_from_text(f"MCP HTTP request timed out: {exc}", auth_headers)
            ) from exc
        except httpx.HTTPError as exc:
            raise MCPConnectorError(
                "connection_error",
                scrub_secrets_from_text(f"MCP HTTP transport error: {exc}", auth_headers),
            ) from exc

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        try:
            init_res = _post(
                client,
                _build_initialize_request(1, SUPPORTED_PROTOCOL_VERSIONS[0]),
                expect_id=1,
            )
            assert init_res is not None
            protocol_version = _extract_negotiated_version(init_res)
            server_info = (
                init_res.get("serverInfo") if isinstance(init_res.get("serverInfo"), dict) else {}
            )

            _post(client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_id=None)

            tools: list[ToolModel] = []
            cursor: str | None = None
            seen_cursors: set[str] = set()
            pages = 0
            req_id = 2

            while True:
                pages += 1
                if pages > max_pages:
                    raise MCPConnectorError(
                        "quota_exceeded", f"Exceeded max pagination pages ({max_pages})."
                    )
                params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
                page_res = _post(
                    client,
                    {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params},
                    expect_id=req_id,
                )
                assert page_res is not None
                req_id += 1
                batch, next_cursor = _parse_tools_from_result(
                    server.name,
                    page_res,
                    max_tools=max_tools,
                    current_count=len(tools),
                )
                tools.extend(batch)
                if not next_cursor:
                    break
                if next_cursor in seen_cursors:
                    raise MCPConnectorError("protocol_error", "Pagination cursor loop detected.")
                seen_cursors.add(next_cursor)
                cursor = next_cursor

            return DiscoveryResult(
                server_name=server.name,
                transport=Transport.HTTP,
                protocol_version=protocol_version,
                server_info=server_info,
                tools=tools,
                pages_fetched=pages,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        finally:
            if session_id:
                try:
                    del_headers = {**base_headers, "Mcp-Session-Id": session_id}
                    client.delete(endpoint.pinned_url, headers=del_headers, extensions=extensions)
                except Exception:
                    pass


def _discover_legacy_sse(
    server: ServerModel,
    *,
    timeout: float,
    max_response_bytes: int,
    max_pages: int,
    max_tools: int,
    auth_headers: Mapping[str, str] | None,
    allow_private_network: bool,
) -> DiscoveryResult:
    """Connect via legacy MCP HTTP+SSE transport (2024-11-05): GET SSE stream + POST endpoint."""
    t0 = time.perf_counter()
    if not server.url:
        raise MCPConnectorError("connection_error", "SSE transport requires server.url.")

    try:
        sse_endpoint = validate_and_resolve_url(
            server.url, allow_private_network=allow_private_network
        )
    except SSRFError as exc:
        raise MCPConnectorError("ssrf_blocked", str(exc)) from exc

    sse_headers: dict[str, str] = {
        "Host": sse_endpoint.host_header,
        "Accept": "text/event-stream",
    }
    if auth_headers:
        sse_headers.update(auth_headers)
    extensions = {"sni_hostname": sse_endpoint.host} if sse_endpoint.scheme == "https" else {}

    events: queue.Queue[tuple[str, str] | Exception] = queue.Queue()
    stop_flag = threading.Event()

    def _sse_reader() -> None:
        try:
            with (
                httpx.Client(timeout=timeout, follow_redirects=False) as stream_client,
                stream_client.stream(
                    "GET",
                    sse_endpoint.pinned_url,
                    headers=sse_headers,
                    extensions=extensions,
                ) as resp,
            ):
                    if resp.status_code >= 400:
                        events.put(
                            MCPConnectorError(
                                "connection_error",
                                f"SSE stream returned status {resp.status_code}.",
                            )
                        )
                        return
                    event_name = "message"
                    data_buf: list[str] = []
                    total_bytes = 0
                    for line in resp.iter_lines():
                        if stop_flag.is_set():
                            return
                        total_bytes += len(line.encode("utf-8", errors="replace"))
                        if total_bytes > max_response_bytes:
                            events.put(
                                MCPConnectorError(
                                    "response_too_large", "SSE stream exceeded byte limit."
                                )
                            )
                            return
                        if line == "":
                            if data_buf:
                                events.put((event_name, "\n".join(data_buf)))
                                event_name = "message"
                                data_buf = []
                        elif line.startswith("event:"):
                            event_name = line[6:].strip()
                        elif line.startswith("data:"):
                            data_buf.append(line[5:].lstrip())
        except httpx.TimeoutException as exc:
            events.put(MCPConnectorError("timeout", f"SSE stream timed out: {exc}"))
        except Exception as exc:
            if not stop_flag.is_set():
                events.put(MCPConnectorError("connection_error", f"SSE stream error: {exc}"))

    t = threading.Thread(target=_sse_reader, daemon=True)
    t.start()

    try:
        deadline = time.monotonic() + timeout
        post_url: str | None = None
        while post_url is None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise MCPConnectorError("timeout", "Timed out waiting for SSE 'endpoint' event.")
            try:
                ev = events.get(timeout=rem)
            except queue.Empty as exc:
                raise MCPConnectorError(
                    "timeout", "Timed out waiting for SSE 'endpoint' event."
                ) from exc
            if isinstance(ev, Exception):
                raise ev
            ev_name, ev_data = ev
            if ev_name == "endpoint":
                try:
                    same_origin_url = validate_same_origin(server.url, ev_data.strip())
                    post_resolved = validate_and_resolve_url(
                        same_origin_url, allow_private_network=allow_private_network
                    )
                    post_url = post_resolved.pinned_url
                except SSRFError as exc:
                    raise MCPConnectorError("ssrf_blocked", str(exc)) from exc

        def _wait_for_id(target_id: int) -> dict[str, Any]:
            wait_deadline = time.monotonic() + timeout
            while True:
                rem = wait_deadline - time.monotonic()
                if rem <= 0:
                    raise MCPConnectorError(
                        "timeout", f"Timed out waiting for SSE response id={target_id}."
                    )
                try:
                    ev = events.get(timeout=rem)
                except queue.Empty as exc:
                    raise MCPConnectorError(
                        "timeout", f"Timed out waiting for SSE response id={target_id}."
                    ) from exc
                if isinstance(ev, Exception):
                    raise ev
                ev_name, ev_data = ev
                if ev_name != "message":
                    continue
                try:
                    msg = json.loads(ev_data)
                except json.JSONDecodeError as exc:
                    raise MCPConnectorError(
                        "malformed_response", f"Invalid JSON in SSE event: {exc}"
                    ) from exc
                if isinstance(msg, dict) and msg.get("id") == target_id:
                    return _validate_jsonrpc_response(msg, target_id)

        post_headers = {
            "Host": sse_endpoint.host_header,
            "Content-Type": "application/json",
            **(dict(auth_headers) if auth_headers else {}),
        }
        with httpx.Client(timeout=timeout, follow_redirects=False) as post_client:
            post_client.post(
                post_url,
                headers=post_headers,
                json=_build_initialize_request(1, "2024-11-05"),
                extensions=extensions,
            ).raise_for_status()
            init_res = _wait_for_id(1)
            protocol_version = _extract_negotiated_version(init_res)
            server_info = (
                init_res.get("serverInfo") if isinstance(init_res.get("serverInfo"), dict) else {}
            )

            post_client.post(
                post_url,
                headers=post_headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                extensions=extensions,
            ).raise_for_status()

            tools: list[ToolModel] = []
            cursor: str | None = None
            seen_cursors: set[str] = set()
            pages = 0
            req_id = 2
            while True:
                pages += 1
                if pages > max_pages:
                    raise MCPConnectorError(
                        "quota_exceeded", f"Exceeded max pagination pages ({max_pages})."
                    )
                params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
                post_client.post(
                    post_url,
                    headers=post_headers,
                    json={"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params},
                    extensions=extensions,
                ).raise_for_status()
                page_res = _wait_for_id(req_id)
                req_id += 1
                batch, next_cursor = _parse_tools_from_result(
                    server.name,
                    page_res,
                    max_tools=max_tools,
                    current_count=len(tools),
                )
                tools.extend(batch)
                if not next_cursor:
                    break
                if next_cursor in seen_cursors:
                    raise MCPConnectorError("protocol_error", "Pagination cursor loop detected.")
                seen_cursors.add(next_cursor)
                cursor = next_cursor

        return DiscoveryResult(
            server_name=server.name,
            transport=Transport.SSE,
            protocol_version=protocol_version,
            server_info=server_info,
            tools=tools,
            pages_fetched=pages,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
    finally:
        stop_flag.set()


def discover_server_tools(
    server: ServerModel,
    *,
    timeout: float = 8.0,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_tools: int = DEFAULT_MAX_TOOLS,
    auth_headers: Mapping[str, str] | None = None,
    allow_private_network: bool = False,
    allowed_env_keys: Iterable[str] = (),
) -> DiscoveryResult:
    """Connect to an MCP server (stdio, Streamable HTTP, or legacy SSE) and discover tools."""
    if server.tools:
        return DiscoveryResult(
            server_name=server.name,
            transport=server.transport,
            tools=list(server.tools),
        )

    transport = server.transport
    if transport == Transport.UNKNOWN:
        if server.command:
            transport = Transport.STDIO
        elif server.url:
            transport = Transport.SSE if "sse" in server.url.lower() else Transport.HTTP

    if transport == Transport.STDIO:
        return _discover_stdio(
            server,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            max_pages=max_pages,
            max_tools=max_tools,
            allowed_env_keys=allowed_env_keys,
        )
    if transport == Transport.HTTP:
        return _discover_streamable_http(
            server,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            max_pages=max_pages,
            max_tools=max_tools,
            auth_headers=auth_headers,
            allow_private_network=allow_private_network,
        )
    if transport == Transport.SSE:
        return _discover_legacy_sse(
            server,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            max_pages=max_pages,
            max_tools=max_tools,
            auth_headers=auth_headers,
            allow_private_network=allow_private_network,
        )

    return DiscoveryResult(
        server_name=server.name,
        transport=transport,
        errors=["No supported transport or command/url configured."],
    )


def enumerate_server_tools(server: ServerModel, timeout: float = 8.0) -> list[ToolModel]:
    """Backward-compatible wrapper returning discovered tools or [] on connection errors."""
    if server.tools:
        return server.tools
    try:
        return discover_server_tools(server, timeout=timeout).tools
    except MCPConnectorError:
        return []
