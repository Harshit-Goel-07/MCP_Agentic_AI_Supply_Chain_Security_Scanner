"""User-scoped configuration, immutable approval fingerprints, and OS-backed secret lookup."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

from pydantic import BaseModel, Field

from mcpscan_agent.secrets import (
    delete_agent_credential,
    load_agent_credential,
    restrict_file_permissions,
    store_agent_credential,
)


def default_config_dir() -> Path:
    return Path(os.environ.get("MCPSCAN_AGENT_HOME") or (Path.home() / ".mcpscan-agent"))


def default_config_path() -> Path:
    """Return user-local config path (never requires administrator privileges)."""
    return default_config_dir() / "config.json"


def resolve_executable_identity(command: str | None) -> str:
    """Resolve executable path for deterministic approval fingerprinting."""
    if not command or not command.strip():
        return ""
    base = command.strip().split()[0]
    if base in ("python", "python3", "python.exe"):
        return str(Path(sys.executable).resolve())
    found = shutil.which(base)
    if found:
        return str(Path(found).resolve())
    p = Path(base).expanduser()
    if p.exists():
        return str(p.resolve())
    return base


def compute_file_sha256(file_path: str | Path | None) -> str:
    """Compute SHA-256 of an existing regular file, or '' if not a local file."""
    if not file_path:
        return ""
    p = Path(file_path)
    try:
        if not p.is_file():
            return ""
        h = hashlib.sha256()
        with p.open("rb") as fh:
            while chunk := fh.read(65_536):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def compute_script_target_sha256(args: list[str], *, base_dir: Path | None = None) -> str:
    """Hash local script arguments (e.g. `.py`, `.js`, `.ts`, `.sh`) when present on disk."""
    hashes: dict[str, str] = {}
    for arg in args:
        if not arg or arg.startswith("-"):
            continue
        candidate = Path(arg).expanduser()
        if not candidate.is_absolute() and base_dir is not None and not candidate.exists():
            candidate = base_dir / candidate
        digest = compute_file_sha256(candidate)
        if digest:
            hashes[str(candidate.resolve())] = digest
    if not hashes:
        return ""
    return hashlib.sha256(json.dumps(hashes, sort_keys=True).encode("utf-8")).hexdigest()


def compute_runtime_binary_fingerprint(
    command: str | None,
    args: list[str],
    *,
    config_path: Path | None = None,
) -> str:
    """Compute SHA-256 over the resolved executable binary and any local script arguments."""
    exe_resolved = resolve_executable_identity(command)
    exe_sha256 = compute_file_sha256(exe_resolved)
    script_sha256 = compute_script_target_sha256(
        args, base_dir=config_path.parent if config_path else None
    )
    if not exe_sha256 and not script_sha256:
        return ""
    payload = json.dumps(
        {"executable_sha256": exe_sha256, "script_sha256": script_sha256},
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_server_config_fingerprint(
    *,
    name: str,
    transport: str,
    command: str | None,
    args: list[str],
    endpoint_url: str | None,
    allowed_env_keys: list[str],
    config_path: Path | None = None,
) -> str:
    """Immutable SHA-256 fingerprint of an approved MCP server's execution/connection config."""
    del config_path
    exe_resolved = resolve_executable_identity(command)
    payload = json.dumps(
        {
            "name": name,
            "transport": transport,
            "executable_resolved": exe_resolved,
            "command": command or "",
            "args": list(args),
            "endpoint_url": endpoint_url or "",
            "allowed_env_keys": sorted(allowed_env_keys),
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ApprovedServer(BaseModel):
    """Explicitly user-approved MCP server target bound to an immutable config fingerprint."""

    name: str
    client: str
    config_path: str
    transport: str = "stdio"
    executable_resolved: str = ""
    executable_sha256: str = ""
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    url: str | None = None
    allowed_env_keys: list[str] = Field(default_factory=list)
    allow_private_network: bool = False
    config_fingerprint: str = ""


class AgentConfig(BaseModel):
    """Local state for an enrolled MCPScan Agent (credentials stored in OS store, not JSON)."""

    api_url: str = "http://127.0.0.1:8099"
    agent_id: str | None = None
    org_id: str | None = None
    agent_name: str = "local-agent"
    credential_backend: str | None = None
    allow_insecure_http: bool = False
    allow_insecure_file_cred_store: bool = False
    revoked: bool = False
    approved_servers: list[ApprovedServer] = Field(default_factory=list)


def load_config(path: Path | None = None) -> AgentConfig:
    cfg_path = path or default_config_path()
    if not cfg_path.is_file():
        return AgentConfig()
    return AgentConfig.model_validate_json(cfg_path.read_text(encoding="utf-8"))


def save_config(cfg: AgentConfig, path: Path | None = None) -> Path:
    cfg_path = path or default_config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(cfg.model_dump_json(indent=2), encoding="utf-8")
    restrict_file_permissions(cfg_path)
    return cfg_path


def save_credential_for_config(cfg: AgentConfig, credential: str, cfg_path: Path | None = None) -> str:
    base_dir = (cfg_path or default_config_path()).parent
    account = cfg.agent_id or cfg.agent_name or "default"
    backend = store_agent_credential(
        base_dir,
        account,
        credential,
        allow_file_fallback=cfg.allow_insecure_file_cred_store,
    )
    cfg.credential_backend = backend
    cfg.revoked = False
    save_config(cfg, cfg_path)
    return backend


def get_credential_for_config(cfg: AgentConfig, cfg_path: Path | None = None) -> str | None:
    if cfg.revoked:
        return None
    base_dir = (cfg_path or default_config_path()).parent
    account = cfg.agent_id or cfg.agent_name or "default"
    return load_agent_credential(
        base_dir,
        account,
        allow_file_fallback=cfg.allow_insecure_file_cred_store,
    )


def clear_credential_for_config(cfg: AgentConfig, cfg_path: Path | None = None) -> None:
    base_dir = (cfg_path or default_config_path()).parent
    account = cfg.agent_id or cfg.agent_name or "default"
    delete_agent_credential(base_dir, account)
    cfg.credential_backend = None
    save_config(cfg, cfg_path)
