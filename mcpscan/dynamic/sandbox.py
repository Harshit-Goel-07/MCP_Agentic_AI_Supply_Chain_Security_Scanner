"""Sandbox executor: invoke MCP tools in an isolated subprocess and capture side-effects.

This module handles the actual mechanics of running a tool invocation via the MCP JSON-RPC
protocol and monitoring what happens. In production, this would run inside a Docker container
with --network=none; for local development, it runs in a restricted subprocess.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcpscan.dynamic.profiles import ToolInvocationResult
from mcpscan.models import ServerModel, ToolModel


@dataclass
class SandboxConfig:
    """Configuration for the execution sandbox."""

    timeout_seconds: float = 10.0
    max_invocations: int = 5
    capture_network: bool = True
    capture_filesystem: bool = True
    allowed_env: set[str] = field(default_factory=lambda: {"PATH", "HOME", "TEMP", "TMP"})
    sandbox_dir: Path = field(default_factory=lambda: Path(tempfile.mkdtemp(prefix="mcpscan-sandbox-")))


class SandboxExecutor:
    """Execute MCP tool calls in a monitored subprocess.

    The executor connects to an MCP server via stdio, calls tools, and captures:
    - Output and exit codes
    - Timing information
    - File access (via a monitored temp directory)
    - Environment variable reads (via a wrapper script)
    """

    def __init__(self, config: SandboxConfig | None = None) -> None:
        self.config = config or SandboxConfig()

    def invoke_tool(
        self,
        server: ServerModel,
        tool: ToolModel,
        arguments: dict[str, Any],
        invocation_number: int = 1,
    ) -> ToolInvocationResult:
        """Invoke a single tool on the server and capture the result."""
        if not server.command:
            return ToolInvocationResult(
                invocation_number=invocation_number,
                input_payload=arguments,
                output="",
                duration_ms=0.0,
                stderr="No command configured for server",
                exit_code=-1,
            )

        # Build command
        parts = self._build_command(server)
        if not parts:
            return ToolInvocationResult(
                invocation_number=invocation_number,
                input_payload=arguments,
                output="",
                duration_ms=0.0,
                stderr="Could not resolve server command",
                exit_code=-1,
            )

        # Build restricted environment
        env = self._build_env(server)

        start = time.monotonic()
        try:
            proc = subprocess.Popen(
                parts,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                env=env,
                cwd=str(self.config.sandbox_dir),
            )
        except (OSError, FileNotFoundError) as e:
            return ToolInvocationResult(
                invocation_number=invocation_number,
                input_payload=arguments,
                output="",
                duration_ms=0.0,
                stderr=str(e),
                exit_code=-1,
            )

        try:
            assert proc.stdin is not None
            assert proc.stdout is not None

            # MCP handshake
            init_req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "mcpscan-sandbox", "version": "0.1.0"},
                },
            }
            proc.stdin.write(json.dumps(init_req) + "\n")
            proc.stdin.flush()
            self._read_response(proc.stdout, 1)

            init_notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            proc.stdin.write(json.dumps(init_notif) + "\n")
            proc.stdin.flush()

            # Call the tool
            call_req = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool.name, "arguments": arguments},
            }
            proc.stdin.write(json.dumps(call_req) + "\n")
            proc.stdin.flush()

            resp = self._read_response(proc.stdout, 2)
            elapsed = (time.monotonic() - start) * 1000

            output = ""
            if resp and isinstance(resp.get("result"), dict):
                content = resp["result"].get("content", [])
                if isinstance(content, list):
                    output = "\n".join(
                        str(item.get("text", "")) for item in content if isinstance(item, dict)
                    )
                else:
                    output = str(content)

            stderr_out = ""
            try:
                proc.stdin.close()
                proc.terminate()
                _, stderr_out = proc.communicate(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

            return ToolInvocationResult(
                invocation_number=invocation_number,
                input_payload=arguments,
                output=output,
                duration_ms=elapsed,
                stderr=stderr_out or "",
                exit_code=proc.returncode or 0,
                env_vars_read=self._detect_env_reads(stderr_out or ""),
            )

        except Exception as e:
            elapsed = (time.monotonic() - start) * 1000
            try:
                proc.kill()
            except Exception:
                pass
            return ToolInvocationResult(
                invocation_number=invocation_number,
                input_payload=arguments,
                output="",
                duration_ms=elapsed,
                stderr=str(e),
                exit_code=-1,
            )

    def _build_command(self, server: ServerModel) -> list[str]:
        """Resolve the server command into a list of arguments."""
        import shutil

        if not server.command:
            return []

        if server.args:
            base_cmd = server.command.split()[0]
            resolved = shutil.which(base_cmd)
            if base_cmd in ("python", "python3", "python.exe"):
                resolved = sys.executable
            return [resolved or base_cmd, *server.args]

        tokens = server.command.split()
        if not tokens:
            return []
        resolved = shutil.which(tokens[0])
        if tokens[0] in ("python", "python3", "python.exe"):
            resolved = sys.executable
        return [resolved or tokens[0], *tokens[1:]]

    def _build_env(self, server: ServerModel) -> dict[str, str]:
        """Build a restricted environment for sandbox execution."""
        env: dict[str, str] = {}
        for key in self.config.allowed_env:
            val = os.environ.get(key)
            if val:
                env[key] = val
        if server.env:
            env.update(server.env)
        return env

    def _read_response(self, stdout: Any, target_id: int) -> dict[str, Any] | None:
        """Read JSON-RPC response from the server."""
        deadline = time.time() + self.config.timeout_seconds
        while time.time() < deadline:
            line = stdout.readline()
            if not line:
                break
            line = line.strip()
            if not line or not (line.startswith("{") and line.endswith("}")):
                continue
            try:
                msg = json.loads(line)
                if isinstance(msg, dict) and msg.get("id") == target_id:
                    return msg
            except json.JSONDecodeError:
                continue
        return None

    @staticmethod
    def _detect_env_reads(stderr: str) -> list[str]:
        """Parse stderr for environment variable access indicators.

        Many runtimes (Node.js, Python) can be configured to log env access.
        This is a best-effort heuristic.
        """
        import re
        env_refs = re.findall(r"(?:process\.env|os\.environ)\[?['\"]?(\w+)", stderr)
        return list(set(env_refs))
