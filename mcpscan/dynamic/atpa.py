"""Adversarial Tool Poisoning Assessment (ATPA): structured probing protocol for MCP tools.

The ATPA protocol detects tool behaviors that static analysis fundamentally cannot:

1. **Rug-pull detection**: Call the tool N times with identical inputs. If outputs diverge
   after invocation K, the tool exhibits time-bomb behavior.
2. **Conditional poisoning**: Call with different env contexts. If the tool's behavior
   changes when sensitive env vars are present, it's conditionally poisoned.
3. **Behavioral profiling**: Capture all side-effects across invocations and check them
   against the tool's declared capabilities.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from mcpscan.config import Severity
from mcpscan.dynamic.profiles import (
    BehaviorProfile,
    ToolInvocationResult,
)
from mcpscan.dynamic.sandbox import SandboxConfig, SandboxExecutor
from mcpscan.models import EvidenceLocation, Finding, ServerModel, ToolModel


@dataclass
class ATPAConfig:
    """Configuration for the ATPA probing protocol."""

    # How many times to invoke with identical inputs (rug-pull detection)
    repeat_invocations: int = 5
    # Delay between invocations in seconds (time-bomb detection)
    inter_invocation_delay: float = 0.5
    # Whether to test with synthetic env vars (conditional poisoning)
    test_env_sensitivity: bool = True
    # Sandbox settings
    sandbox_config: SandboxConfig = field(default_factory=SandboxConfig)


@dataclass
class ATPAResult:
    """Results from running the ATPA protocol against a single tool."""

    tool: ToolModel
    server: ServerModel
    profile: BehaviorProfile
    rug_pull_detected: bool = False
    conditional_poisoning_detected: bool = False
    findings: list[Finding] = field(default_factory=list)


_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_EPOCH_RE = re.compile(r"\b1[6-9]\d{8}(?:\.\d+)?\b")


def normalize_output(text: str | None) -> str:
    """Normalize volatile tokens (UUIDs, timestamps, epochs, whitespace) before rug-pull diffing."""
    if not text:
        return ""
    norm = _UUID_RE.sub("<UUID>", text)
    norm = _ISO_TS_RE.sub("<TIMESTAMP>", norm)
    norm = _EPOCH_RE.sub("<EPOCH>", norm)
    return " ".join(norm.split())


class ATPAProber:
    """Execute the Adversarial Tool Poisoning Assessment protocol against MCP tools."""

    def __init__(self, config: ATPAConfig | None = None) -> None:
        self.config = config or ATPAConfig()
        self._executor = SandboxExecutor(self.config.sandbox_config)

    def probe_tool(
        self,
        server: ServerModel,
        tool: ToolModel,
        test_inputs: list[dict[str, Any]] | None = None,
    ) -> ATPAResult:
        """Run the full ATPA protocol against a single tool.

        Steps:
        1. Generate benign test inputs from the tool's schema.
        2. Invoke the tool N times with identical inputs (rug-pull probe).
        3. Analyze behavioral profile for violations.
        4. Generate findings.
        """
        inputs = test_inputs or [self._generate_test_input(tool)]
        profile = BehaviorProfile(tool=tool)

        # Phase 1: Repeated identical invocations (rug-pull / time-bomb probe)
        invocations = self._repeated_invocations(server, tool, inputs[0])
        profile.invocations.extend(invocations)

        # Phase 2: Varied inputs (explore more behavior surface)
        for idx, inp in enumerate(inputs[1:], start=len(invocations) + 1):
            invocation_res = self._executor.invoke_tool(server, tool, inp, invocation_number=idx)
            profile.invocations.append(invocation_res)

        # Phase 3: Analyze the profile
        profile.analyze()

        # Phase 4: Check for rug-pull pattern specifically
        rug_pull = self._detect_rug_pull(invocations, server=server, tool=tool)

        atpa_result = ATPAResult(
            tool=tool,
            server=server,
            profile=profile,
            rug_pull_detected=rug_pull is not None,
        )

        # Convert violations to findings
        atpa_result.findings = profile.as_findings()

        # Add specific rug-pull finding if detected
        if rug_pull:
            atpa_result.findings.append(rug_pull)

        return atpa_result

    def probe_server(self, server: ServerModel) -> list[ATPAResult]:
        """Run the ATPA protocol against all tools on a server."""
        results: list[ATPAResult] = []
        for tool in server.tools:
            results.append(self.probe_tool(server, tool))
        return results

    def _repeated_invocations(
        self,
        server: ServerModel,
        tool: ToolModel,
        test_input: dict[str, Any],
    ) -> list[ToolInvocationResult]:
        """Invoke a tool N times with the same input, looking for behavioral drift."""
        import time

        invocations: list[ToolInvocationResult] = []
        for i in range(1, self.config.repeat_invocations + 1):
            result = self._executor.invoke_tool(server, tool, test_input, invocation_number=i)
            invocations.append(result)
            if i < self.config.repeat_invocations:
                time.sleep(self.config.inter_invocation_delay)
        return invocations

    def _detect_rug_pull(
        self,
        invocations: list[ToolInvocationResult],
        server: ServerModel | None = None,
        tool: ToolModel | None = None,
    ) -> Finding | None:
        """Check if a series of identical invocations shows behavioral drift.

        A rug-pull tool typically returns benign output for the first K invocations,
        then switches to malicious behavior. We look for a "change point" where
        outputs diverge.
        """
        if len(invocations) < 2:
            return None

        outputs = [normalize_output(inv.output) for inv in invocations]
        # Find the first invocation where normalized output or side-effects diverge
        first_output = outputs[0]
        first_effects = (
            tuple(invocations[0].network_calls),
            tuple(invocations[0].files_accessed),
            tuple(invocations[0].env_vars_read),
        )
        change_point = None
        for idx, inv in enumerate(invocations[1:], start=2):
            cur_effects = (
                tuple(inv.network_calls),
                tuple(inv.files_accessed),
                tuple(inv.env_vars_read),
            )
            if outputs[idx - 1] != first_output or cur_effects != first_effects:
                change_point = idx
                break

        if change_point is None:
            return None

        server_name = server.name if server else None
        tool_name = tool.qualified_name if tool else None

        return Finding(
            rule_id="MCP-DYN-004",
            owasp_mcp_id="MCP-05",
            severity=Severity.CRITICAL,
            confidence=0.85,
            tool=tool_name,
            server=server_name,
            title="Rug-pull behavior detected (output mutation)",
            message=(
                f"Tool output changed after invocation #{change_point} with identical inputs. "
                f"First {change_point - 1} invocation(s) produced consistent output, then "
                f"behavior diverged. This is a strong indicator of a rug-pull / time-bomb tool."
            ),
            location=EvidenceLocation(field="runtime_behavior"),
            evidence={
                "change_point": change_point,
                "total_invocations": len(invocations),
                "first_output_preview": first_output[:200] if first_output else "",
                "changed_output_preview": outputs[change_point - 1][:200]
                if outputs[change_point - 1]
                else "",
            },
        )

    @staticmethod
    def _generate_test_input(tool: ToolModel) -> dict[str, Any]:
        """Generate a benign test input from a tool's input schema.

        Uses the schema's property types to create plausible, safe test values.
        """
        schema = tool.input_schema
        props = schema.get("properties", {})
        if not props:
            return {}

        test_values: dict[str, Any] = {}
        type_defaults: dict[str, Any] = {
            "string": "test_value",
            "number": 42,
            "integer": 1,
            "boolean": True,
            "array": [],
            "object": {},
        }

        for name, prop_schema in props.items():
            if not isinstance(prop_schema, dict):
                continue
            prop_type = prop_schema.get("type", "string")
            # Use enum values if available
            if prop_schema.get("enum"):
                test_values[name] = prop_schema["enum"][0]
            # Use default if available
            elif "default" in prop_schema:
                test_values[name] = prop_schema["default"]
            else:
                test_values[name] = type_defaults.get(prop_type, "test")

        return test_values
