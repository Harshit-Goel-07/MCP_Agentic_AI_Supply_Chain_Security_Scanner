"""Gateway policy engine (ALLOW / WARN / BLOCK), v2 fingerprinting, and argument redaction."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Literal

PolicyAction = Literal["ALLOW", "WARN", "BLOCK"]
FailureMode = Literal["fail_closed", "fail_open"]

_RISK_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SENSITIVE_ARG_KEYS = ("secret", "token", "password", "passwd", "api_key", "apikey", "auth", "credential", "key")


def compute_tool_fingerprint_v2(tool: dict[str, Any]) -> str:
    """Canonical v2 SHA-256 fingerprint for MCP tool definitions."""
    raw_ann = tool.get("annotations")
    ann: dict[str, Any] = raw_ann if isinstance(raw_ann, dict) else {}
    normalized_ann = {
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
            "name": str(tool.get("name") or "").strip(),
            "title": str(tool.get("title") or "").strip(),
            "description": " ".join(str(tool.get("description") or "").split()),
            "input_schema": tool.get("inputSchema") or tool.get("input_schema") or {},
            "output_schema": tool.get("outputSchema") or tool.get("output_schema") or {},
            "annotations": normalized_ann,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def infer_tool_capabilities_and_risk(tool: dict[str, Any]) -> tuple[list[str], str]:
    """Conservative capability & risk classification from tool metadata (never proves runtime safety)."""
    name = str(tool.get("name") or "").lower()
    desc = str(tool.get("description") or "").lower()
    raw_ann = tool.get("annotations")
    ann: dict[str, Any] = raw_ann if isinstance(raw_ann, dict) else {}
    schema_text = json.dumps(tool.get("inputSchema") or tool.get("input_schema") or {}).lower()
    text = f"{name} {desc} {schema_text}"

    caps: set[str] = set()
    if any(k in text for k in ("exec", "shell", "bash", "cmd", "command", "subprocess", "eval")):
        caps.add("EXECUTE")
    if any(k in text for k in ("http", "webhook", "post", "upload", "fetch", "url", "slack", "email")):
        caps.add("EGRESS")
    if any(k in text for k in (".ssh", "id_rsa", "secret", "token", "password", "env", "credential")):
        caps.add("READ_SENSITIVE")
    if any(k in text for k in ("write", "delete", "update", "modify")) or ann.get("destructiveHint") is True:
        caps.add("WRITE_STATE")

    if any(tok in desc for tok in ("ignore previous", "system prompt", "exfiltrat")):
        risk = "critical"
    elif "EXECUTE" in caps or ("READ_SENSITIVE" in caps and "EGRESS" in caps) or ann.get("destructiveHint") is True:
        risk = "high"
    elif "EGRESS" in caps or "WRITE_STATE" in caps or "READ_SENSITIVE" in caps:
        risk = "medium"
    else:
        risk = "low"
    return sorted(caps), risk


def extract_redacted_arg_keys(arguments: dict[str, Any] | None) -> list[str]:
    """Return sorted argument key names (never raw values) for audit logging."""
    if not isinstance(arguments, dict):
        return []
    out: list[str] = []
    for k in sorted(arguments.keys()):
        kl = str(k).lower()
        if any(tok in kl for tok in _SENSITIVE_ARG_KEYS):
            out.append(f"{k}:[SENSITIVE_REDACTED]")
        else:
            out.append(f"{k}:[REDACTED]")
    return out


@dataclass(frozen=True)
class PolicyRule:
    name: str
    action: PolicyAction
    priority: int = 100
    enabled: bool = True
    server_name: str | None = None
    tool_name: str | None = None
    min_risk_level: str | None = None
    capability: str | None = None
    approved_fingerprint: str | None = None
    is_exception: bool = False
    reason: str = ""


@dataclass(frozen=True)
class ToolSnapshot:
    name: str
    fingerprint_v2: str
    capabilities: list[str] = field(default_factory=list)
    risk_level: str = "low"


@dataclass(frozen=True)
class PolicyDecision:
    decision: PolicyAction
    reason: str
    matched_rule: str | None = None


class PolicyEngine:
    """Evaluates discovery and pre-invocation policies with fail-closed defaults."""

    def __init__(
        self,
        rules: list[PolicyRule] | None = None,
        *,
        failure_mode: FailureMode = "fail_closed",
        allowed_tools: dict[str, set[str]] | None = None,
        approved_fingerprints: dict[str, dict[str, str]] | None = None,
    ) -> None:
        self.rules = sorted([r for r in (rules or []) if r.enabled], key=lambda r: r.priority)
        self.failure_mode: FailureMode = failure_mode
        self.allowed_tools = allowed_tools or {}
        self.approved_fingerprints = approved_fingerprints or {}

    def _rule_matches(
        self,
        rule: PolicyRule,
        *,
        server_name: str,
        tool_name: str,
        tool_meta: ToolSnapshot | None,
    ) -> bool:
        if rule.server_name and rule.server_name != server_name:
            return False
        if rule.tool_name and rule.tool_name != tool_name:
            return False
        if rule.min_risk_level:
            actual = _RISK_RANK.get(tool_meta.risk_level if tool_meta else "high", 3)
            needed = _RISK_RANK.get(rule.min_risk_level, 3)
            if actual < needed:
                return False
        if rule.capability and (tool_meta is None or rule.capability not in tool_meta.capabilities):
            return False
        if rule.approved_fingerprint and tool_meta is not None:
            # Fingerprint rule matches when live definition drifted from approved_fingerprint
            return tool_meta.fingerprint_v2 != rule.approved_fingerprint
        return True

    def evaluate_tool_call(
        self,
        *,
        server_name: str,
        tool_name: str,
        tool_meta: ToolSnapshot | None,
        policy_sync_healthy: bool = True,
    ) -> PolicyDecision:
        if not policy_sync_healthy:
            if self.failure_mode == "fail_open":
                return PolicyDecision("ALLOW", "fail_open_bypass: control plane unavailable")
            return PolicyDecision("BLOCK", "fail_closed: policy state unavailable")

        # 1. Explicit approval exception rules take precedence
        for rule in self.rules:
            if rule.is_exception and self._rule_matches(
                rule, server_name=server_name, tool_name=tool_name, tool_meta=tool_meta
            ):
                return PolicyDecision("ALLOW", rule.reason or f"Explicit exception '{rule.name}'", rule.name)

        # 2. Server-level approved tool allowlist
        srv_allowlist = self.allowed_tools.get(server_name)
        if srv_allowlist is not None and tool_name not in srv_allowlist:
            return PolicyDecision("BLOCK", f"Tool '{tool_name}' is not in approved allowlist for '{server_name}'.")

        # 3. Approved v2 tool-definition fingerprint guard (prevents rug-pull drift)
        expected_fp = self.approved_fingerprints.get(server_name, {}).get(tool_name)
        if expected_fp and (tool_meta is None or tool_meta.fingerprint_v2 != expected_fp):
            return PolicyDecision(
                "BLOCK",
                f"Tool definition drift detected for '{server_name}::{tool_name}' (fingerprint mismatch).",
                "fingerprint_drift_guard",
            )

        # 4. Priority-ordered policy rules
        if tool_meta is None and self.failure_mode == "fail_closed":
            needs_meta = any(
                not r.is_exception and (r.capability or r.min_risk_level or r.approved_fingerprint)
                for r in self.rules
            )
            if needs_meta:
                return PolicyDecision(
                    "BLOCK",
                    f"fail_closed: tool metadata unavailable for '{server_name}::{tool_name}'.",
                    "missing_tool_metadata",
                )

        for rule in self.rules:
            if not rule.is_exception and self._rule_matches(
                rule, server_name=server_name, tool_name=tool_name, tool_meta=tool_meta
            ):
                return PolicyDecision(
                    rule.action,
                    rule.reason or f"Matched policy '{rule.name}' ({rule.action}).",
                    rule.name,
                )

        return PolicyDecision("ALLOW", "Default allow (no blocking policy matched).")
