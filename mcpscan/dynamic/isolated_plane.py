"""Optional, default-disabled isolated dynamic worker plane (Phase 07).

Enforces fail-closed authorization (feature flag + verified ownership + human review),
strips ambient host/cloud credentials, builds hardened disposable container/microVM specs
(no privileged mode, no host mounts, no host sockets, default-deny network egress, bounded
CPU/RAM/PIDs/time), guarantees ephemeral workspace cleanup on crash/timeout, and redacts outputs.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, Field

from mcpscan.config import Settings
from mcpscan.logging_utils import get_logger, redact_value
from mcpscan.models import ServerModel

_logger = get_logger("mcpscan.dynamic.isolated_plane")

_SENSITIVE_ENV_PREFIXES = (
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_",
    "MCPSCAN_",
    "OPENAI_",
    "ANTHROPIC_",
    "GITHUB_",
    "POSTGRES_",
    "REDIS_",
    "DATABASE_",
)


class DynamicExecutionPolicy(BaseModel):
    """Explicit authorization and resource-quota policy for a dynamic execution."""

    org_id: str = Field(min_length=1)
    owner_verified: bool = False
    human_reviewed: bool = False
    allowed_commands: list[str] = Field(default_factory=list)
    allowed_egress_hosts: list[str] = Field(default_factory=list)
    cpu_limit: str = "0.5"
    memory_limit: str = "256m"
    pids_limit: int = Field(default=64, ge=8, le=256)
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)


@dataclass
class IsolatedRunResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    cleaned_up: bool


def validate_dynamic_authorization(
    settings: Settings,
    policy: DynamicExecutionPolicy,
    server: ServerModel,
) -> None:
    """Fail closed unless dynamic plane is enabled, owned, reviewed, and command-allowlisted."""
    if not settings.enable_dynamic_worker_plane:
        raise PermissionError(
            "Dynamic worker plane is disabled by default; requires isolated sandbox and sign-off."
        )
    if not policy.owner_verified:
        raise PermissionError("Dynamic execution requires verified server ownership.")
    if not policy.human_reviewed:
        raise PermissionError("Dynamic execution requires explicit human review.")
    if not server.command:
        raise ValueError("Server command is required for dynamic execution.")
    cmd_base = Path(server.command.split()[0]).name
    if cmd_base not in policy.allowed_commands:
        raise PermissionError(f"Command '{cmd_base}' is not in the reviewed allowlist.")


def build_disposable_container_args(
    policy: DynamicExecutionPolicy,
    image: str,
    command_parts: list[str],
) -> list[str]:
    """Build hardened container/microVM CLI arguments with zero host mounts and default-deny egress."""
    network_flag = (
        "--network=none" if not policy.allowed_egress_hosts else "--network=mcpscan-egress-proxy"
    )
    return [
        "docker",
        "run",
        "--rm",
        "--init",
        network_flag,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=65534:65534",
        f"--cpus={policy.cpu_limit}",
        f"--memory={policy.memory_limit}",
        f"--pids-limit={policy.pids_limit}",
        "--env=PATH=/usr/local/bin:/usr/bin:/bin",
        image,
        *command_parts,
    ]


def build_minimal_env() -> dict[str, str]:
    """Return a clean environment stripped of all ambient cloud/host/scanner secrets."""
    safe: dict[str, str] = {}
    for key in ("PATH", "SystemRoot", "TEMP", "TMP"):
        import os

        if key in os.environ and not key.startswith(_SENSITIVE_ENV_PREFIXES):
            safe[key] = os.environ[key]
    return safe


@contextmanager
def disposable_workspace() -> Iterator[Path]:
    """Create an ephemeral workspace and guarantee cleanup even on crash or timeout."""
    ws = Path(tempfile.mkdtemp(prefix="mcpscan-dyn-"))
    try:
        yield ws
    finally:
        shutil.rmtree(ws, ignore_errors=True)


def run_contained_subprocess(
    settings: Settings,
    policy: DynamicExecutionPolicy,
    server: ServerModel,
    command_parts: list[str],
) -> IsolatedRunResult:
    """Execute a reviewed command in an ephemeral workspace with stripped env and guaranteed cleanup.

    Note: Subprocess isolation alone is NOT sufficient for untrusted multi-tenant public code;
    production dynamic execution requires microVM/gVisor isolation on Linux.
    """
    validate_dynamic_authorization(settings, policy, server)
    _logger.info(
        "Dynamic isolated execution started",
        extra={
            "structured_extra": {
                "org_id": policy.org_id,
                "server": server.name,
                "egress_policy": "deny" if not policy.allowed_egress_hosts else "allowlist",
            }
        },
    )

    ws_path: Path | None = None
    timed_out = False
    exit_code = -1
    stdout_raw = ""
    stderr_raw = ""

    with disposable_workspace() as ws:
        ws_path = ws
        try:
            proc = subprocess.run(
                command_parts,
                cwd=str(ws),
                env=build_minimal_env(),
                capture_output=True,
                text=True,
                timeout=policy.timeout_seconds,
                check=False,
            )
            exit_code = proc.returncode
            stdout_raw = proc.stdout
            stderr_raw = proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout_raw = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            stderr_raw = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )

    cleaned = not ws_path.exists()
    return IsolatedRunResult(
        exit_code=exit_code,
        stdout=str(redact_value(stdout_raw, max_len=4096)),
        stderr=str(redact_value(stderr_raw, max_len=2048)),
        timed_out=timed_out,
        cleaned_up=cleaned,
    )
