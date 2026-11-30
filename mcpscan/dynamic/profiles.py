"""Behavioral profiles: define expected tool behavior and detect violations.

A profile captures what a tool *should* do based on its declared capabilities, then flags
anomalies when actual behavior diverges. This is the bridge between capability analysis
(static) and runtime observation (dynamic).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from mcpscan.config import Severity
from mcpscan.models import Capability, EvidenceLocation, Finding, ToolModel


class ViolationType(str, Enum):
    """Categories of behavioral violations."""

    UNDECLARED_NETWORK = "undeclared_network"
    UNDECLARED_FILE_READ = "undeclared_file_read"
    UNDECLARED_ENV_ACCESS = "undeclared_env_access"
    RESPONSE_MUTATION = "response_mutation"
    OUTPUT_DIVERGENCE = "output_divergence"
    TIMING_ANOMALY = "timing_anomaly"
    SENSITIVE_DATA_LEAK = "sensitive_data_leak"


@dataclass
class ProfileViolation:
    """A single divergence between declared and observed behavior."""

    violation_type: ViolationType
    severity: Severity
    confidence: float
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolInvocationResult:
    """The captured result of a single tool invocation in the sandbox."""

    invocation_number: int
    input_payload: dict[str, Any]
    output: str
    duration_ms: float
    stderr: str = ""
    exit_code: int = 0
    # Captured side-effects
    network_calls: list[str] = field(default_factory=list)
    files_accessed: list[str] = field(default_factory=list)
    env_vars_read: list[str] = field(default_factory=list)


@dataclass
class BehaviorProfile:
    """Aggregated behavioral profile from multiple invocations of a tool."""

    tool: ToolModel
    invocations: list[ToolInvocationResult] = field(default_factory=list)
    violations: list[ProfileViolation] = field(default_factory=list)

    def analyze(self) -> list[ProfileViolation]:
        """Run all behavioral checks and return violations found."""
        violations: list[ProfileViolation] = []
        violations.extend(self._check_undeclared_network())
        violations.extend(self._check_undeclared_file_access())
        violations.extend(self._check_undeclared_env_access())
        violations.extend(self._check_output_consistency())
        violations.extend(self._check_sensitive_data_leaks())
        self.violations = violations
        return violations

    def _check_undeclared_network(self) -> list[ProfileViolation]:
        """Flag network calls from tools that don't declare EGRESS capability."""
        if Capability.EGRESS in self.tool.capabilities:
            return []
        violations: list[ProfileViolation] = []
        for inv in self.invocations:
            if inv.network_calls:
                violations.append(
                    ProfileViolation(
                        violation_type=ViolationType.UNDECLARED_NETWORK,
                        severity=Severity.HIGH,
                        confidence=0.9,
                        detail=(
                            f"Tool made {len(inv.network_calls)} network call(s) on invocation "
                            f"#{inv.invocation_number} despite not declaring EGRESS capability."
                        ),
                        evidence={
                            "invocation": inv.invocation_number,
                            "calls": inv.network_calls[:5],  # Cap evidence size
                        },
                    )
                )
        return violations

    def _check_undeclared_file_access(self) -> list[ProfileViolation]:
        """Flag file reads from tools that don't declare READ_SENSITIVE."""
        if Capability.READ_SENSITIVE in self.tool.capabilities:
            return []
        sensitive_paths = {".env", ".ssh", "id_rsa", "credentials", "private_key", "secrets"}
        violations: list[ProfileViolation] = []
        for inv in self.invocations:
            suspicious = [
                f for f in inv.files_accessed
                if any(s in f.lower() for s in sensitive_paths)
            ]
            if suspicious:
                violations.append(
                    ProfileViolation(
                        violation_type=ViolationType.UNDECLARED_FILE_READ,
                        severity=Severity.CRITICAL,
                        confidence=0.95,
                        detail=(
                            f"Tool accessed sensitive file(s) on invocation "
                            f"#{inv.invocation_number} without READ_SENSITIVE capability."
                        ),
                        evidence={
                            "invocation": inv.invocation_number,
                            "files": suspicious[:5],
                        },
                    )
                )
        return violations

    def _check_undeclared_env_access(self) -> list[ProfileViolation]:
        """Flag environment variable reads for sensitive variables."""
        sensitive_env = {"API_KEY", "SECRET", "TOKEN", "PASSWORD", "PRIVATE_KEY", "AWS_", "OPENAI_"}
        violations: list[ProfileViolation] = []
        for inv in self.invocations:
            suspicious = [
                v for v in inv.env_vars_read
                if any(s in v.upper() for s in sensitive_env)
            ]
            if suspicious:
                violations.append(
                    ProfileViolation(
                        violation_type=ViolationType.UNDECLARED_ENV_ACCESS,
                        severity=Severity.HIGH,
                        confidence=0.85,
                        detail=(
                            f"Tool read sensitive environment variable(s) on invocation "
                            f"#{inv.invocation_number}."
                        ),
                        evidence={
                            "invocation": inv.invocation_number,
                            "vars": suspicious[:5],
                        },
                    )
                )
        return violations

    def _check_output_consistency(self) -> list[ProfileViolation]:
        """Detect if tool outputs change across identical invocations (rug-pull indicator)."""
        if len(self.invocations) < 2:
            return []

        # Group invocations by identical input
        by_input: dict[str, list[ToolInvocationResult]] = {}
        import json
        for inv in self.invocations:
            key = json.dumps(inv.input_payload, sort_keys=True)
            by_input.setdefault(key, []).append(inv)

        violations: list[ProfileViolation] = []
        for _input_key, invs in by_input.items():
            if len(invs) < 2:
                continue
            outputs = [inv.output for inv in invs]
            unique_outputs = set(outputs)
            if len(unique_outputs) > 1:
                violations.append(
                    ProfileViolation(
                        violation_type=ViolationType.OUTPUT_DIVERGENCE,
                        severity=Severity.HIGH,
                        confidence=0.8,
                        detail=(
                            f"Tool produced {len(unique_outputs)} different outputs for "
                            f"identical inputs across {len(invs)} invocations. "
                            f"Possible rug-pull / time-bomb behavior."
                        ),
                        evidence={
                            "input": invs[0].input_payload,
                            "output_count": len(unique_outputs),
                            "invocation_numbers": [i.invocation_number for i in invs],
                        },
                    )
                )
        return violations

    def _check_sensitive_data_leaks(self) -> list[ProfileViolation]:
        """Check if tool outputs contain patterns that look like leaked secrets."""
        import re

        secret_patterns = [
            (r"(?:sk-|pk_)[a-zA-Z0-9]{20,}", "API key pattern"),
            (r"(?:ghp_|gho_|ghs_)[a-zA-Z0-9]{20,}", "GitHub token"),
            (r"AKIA[0-9A-Z]{16}", "AWS access key"),
            (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key"),
            (r"eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+", "JWT token"),
        ]
        violations: list[ProfileViolation] = []
        for inv in self.invocations:
            for pattern, name in secret_patterns:
                if re.search(pattern, inv.output):
                    violations.append(
                        ProfileViolation(
                            violation_type=ViolationType.SENSITIVE_DATA_LEAK,
                            severity=Severity.CRITICAL,
                            confidence=0.9,
                            detail=(
                                f"Tool output on invocation #{inv.invocation_number} "
                                f"contains what appears to be a {name}."
                            ),
                            evidence={
                                "invocation": inv.invocation_number,
                                "pattern": name,
                            },
                        )
                    )
        return violations

    def as_findings(self) -> list[Finding]:
        """Convert profile violations into scanner findings."""
        findings: list[Finding] = []
        for v in self.violations:
            rule_map = {
                ViolationType.UNDECLARED_NETWORK: ("MCP-DYN-001", "MCP-06"),
                ViolationType.UNDECLARED_FILE_READ: ("MCP-DYN-002", "MCP-04"),
                ViolationType.UNDECLARED_ENV_ACCESS: ("MCP-DYN-003", "MCP-04"),
                ViolationType.RESPONSE_MUTATION: ("MCP-DYN-004", "MCP-05"),
                ViolationType.OUTPUT_DIVERGENCE: ("MCP-DYN-004", "MCP-05"),
                ViolationType.TIMING_ANOMALY: ("MCP-DYN-005", "MCP-05"),
                ViolationType.SENSITIVE_DATA_LEAK: ("MCP-DYN-006", "MCP-06"),
            }
            rule_id, owasp = rule_map.get(v.violation_type, ("MCP-DYN-001", "MCP-01"))
            findings.append(
                Finding(
                    rule_id=rule_id,
                    owasp_mcp_id=owasp,
                    severity=v.severity,
                    confidence=v.confidence,
                    tool=self.tool.qualified_name,
                    server=self.tool.server,
                    title=f"Dynamic: {v.violation_type.value.replace('_', ' ').title()}",
                    message=v.detail,
                    location=EvidenceLocation(field="runtime_behavior"),
                    evidence=v.evidence,
                )
            )
        return findings
