"""Strict input validation models for the public SaaS API.

The public API must never accept or execute OS commands, arguments, or environment variables,
and must bound JSON nesting depth, schema node counts, tool counts, and description lengths.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mcpscan.config import Settings
from mcpscan.models import Capability, ServerModel, ToolModel, Transport


def _measure_json_complexity(
    value: Any,
    *,
    max_depth: int,
    max_nodes: int,
) -> tuple[int, int]:
    """Iteratively measure max nesting depth and total node count of a JSON-like structure."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    nodes = 0
    deepest = 0
    while stack:
        current, depth = stack.pop()
        if depth > deepest:
            deepest = depth
        if deepest > max_depth:
            raise ValueError(f"JSON nesting depth exceeds maximum of {max_depth}.")
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"Schema complexity exceeds maximum of {max_nodes} nodes.")
        if isinstance(current, dict):
            for v in current.values():
                stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))
    return deepest, nodes


class PublicToolInput(BaseModel):
    """Validated tool payload accepted by the public API."""

    model_config = ConfigDict(extra="forbid")

    server: str | None = Field(default=None, max_length=256)
    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=16_384)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    capabilities: list[Capability] = Field(default_factory=list)

    @field_validator("input_schema")
    @classmethod
    def _validate_schema_complexity(cls, v: dict[str, Any]) -> dict[str, Any]:
        settings = Settings()
        _measure_json_complexity(
            v,
            max_depth=settings.api_max_json_depth,
            max_nodes=settings.api_max_schema_nodes,
        )
        return v

    @field_validator("description")
    @classmethod
    def _validate_description_length(cls, v: str) -> str:
        max_len = Settings().api_max_description_length
        if len(v) > max_len:
            raise ValueError(f"Tool description exceeds maximum length of {max_len} characters.")
        return v


class PublicServerInput(BaseModel):
    """Validated server payload accepted by the public API.

    Explicitly rejects ``command``, ``args``, and ``env`` to prevent any command execution
    or credential/environment injection on the public API server.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    transport: Transport = Transport.UNKNOWN
    source_config: str | None = Field(default=None, max_length=512)
    command: Any = None
    args: Any = None
    env: Any = None
    tools: list[PublicToolInput] = Field(default_factory=list)

    @field_validator("command")
    @classmethod
    def _reject_command(cls, v: Any) -> None:
        if v is not None:
            raise ValueError(
                "Executing or submitting server 'command' is forbidden on the public API."
            )
        return None

    @field_validator("args")
    @classmethod
    def _reject_args(cls, v: Any) -> None:
        if v is not None and v != []:
            raise ValueError("Submitting server 'args' is forbidden on the public API.")
        return None

    @field_validator("env")
    @classmethod
    def _reject_env(cls, v: Any) -> None:
        if v is not None and v != {}:
            raise ValueError("Submitting server 'env' is forbidden on the public API.")
        return None

    @field_validator("tools")
    @classmethod
    def _validate_tools_count(cls, v: list[PublicToolInput]) -> list[PublicToolInput]:
        max_tools = Settings().api_max_tools_per_server
        if len(v) > max_tools:
            raise ValueError(f"Server exceeds maximum of {max_tools} tools.")
        return v


class PublicScanRequest(BaseModel):
    """Validated scan request for ``POST /api/v1/scans`` and ``POST /api/v1/scans/sarif``."""

    model_config = ConfigDict(extra="forbid")

    servers: list[PublicServerInput] = Field(min_length=1)
    enable_semantic: bool = False

    @model_validator(mode="after")
    def _validate_totals(self) -> PublicScanRequest:
        settings = Settings()
        if len(self.servers) > settings.api_max_servers:
            raise ValueError(f"Request exceeds maximum of {settings.api_max_servers} servers.")
        total_tools = sum(len(s.tools) for s in self.servers)
        if total_tools > settings.api_max_total_tools:
            raise ValueError(
                f"Request exceeds maximum of {settings.api_max_total_tools} total tools."
            )
        return self

    def to_server_models(self) -> list[ServerModel]:
        models: list[ServerModel] = []
        for srv in self.servers:
            tools = [
                ToolModel(
                    server=t.server or srv.name,
                    name=t.name,
                    description=t.description,
                    input_schema=t.input_schema,
                    capabilities=t.capabilities,
                )
                for t in srv.tools
            ]
            models.append(
                ServerModel(
                    name=srv.name,
                    transport=srv.transport,
                    source_config=srv.source_config,
                    command=None,
                    args=[],
                    env={},
                    tools=tools,
                )
            )
        return models
