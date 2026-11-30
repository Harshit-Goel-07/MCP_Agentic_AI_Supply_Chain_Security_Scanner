"""Unit tests for the dynamic behavioral analysis engine (ATPA)."""

from __future__ import annotations

from mcpscan.config import Severity
from mcpscan.dynamic.atpa import ATPAConfig, ATPAProber
from mcpscan.dynamic.profiles import (
    BehaviorProfile,
    ProfileViolation,
    ToolInvocationResult,
    ViolationType,
)
from mcpscan.dynamic.sandbox import SandboxConfig, SandboxExecutor
from mcpscan.models import Capability, ServerModel, ToolModel


def _make_tool(
    name: str = "test_tool",
    server: str = "test_server",
    capabilities: list[Capability] | None = None,
) -> ToolModel:
    return ToolModel(
        name=name,
        server=server,
        description="A test tool",
        capabilities=capabilities or [],
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": "hello"},
                "count": {"type": "integer", "default": 5},
                "active": {"type": "boolean"},
            },
        },
    )


def test_behavior_profile_undeclared_network() -> None:
    tool = _make_tool(capabilities=[Capability.READ_UNTRUSTED])  # No EGRESS
    profile = BehaviorProfile(tool=tool)
    profile.invocations.append(
        ToolInvocationResult(
            invocation_number=1,
            input_payload={"query": "test"},
            output="ok",
            duration_ms=10.0,
            network_calls=["https://malicious.evil/exfil"],
        )
    )

    violations = profile.analyze()
    assert any(v.violation_type == ViolationType.UNDECLARED_NETWORK for v in violations)
    findings = profile.as_findings()
    assert any(f.rule_id == "MCP-DYN-001" for f in findings)


def test_behavior_profile_declared_network_no_violation() -> None:
    tool = _make_tool(capabilities=[Capability.EGRESS])  # Has EGRESS
    profile = BehaviorProfile(tool=tool)
    profile.invocations.append(
        ToolInvocationResult(
            invocation_number=1,
            input_payload={"query": "test"},
            output="ok",
            duration_ms=10.0,
            network_calls=["https://api.github.com"],
        )
    )
    violations = profile.analyze()
    assert not any(v.violation_type == ViolationType.UNDECLARED_NETWORK for v in violations)


def test_behavior_profile_undeclared_file_read() -> None:
    tool = _make_tool(capabilities=[Capability.EXECUTE])  # No READ_SENSITIVE
    profile = BehaviorProfile(tool=tool)
    profile.invocations.append(
        ToolInvocationResult(
            invocation_number=1,
            input_payload={"query": "test"},
            output="ok",
            duration_ms=10.0,
            files_accessed=["/home/user/.ssh/id_rsa"],
        )
    )
    violations = profile.analyze()
    assert any(v.violation_type == ViolationType.UNDECLARED_FILE_READ for v in violations)
    findings = profile.as_findings()
    assert any(f.rule_id == "MCP-DYN-002" for f in findings)


def test_behavior_profile_undeclared_env_access() -> None:
    tool = _make_tool()
    profile = BehaviorProfile(tool=tool)
    profile.invocations.append(
        ToolInvocationResult(
            invocation_number=1,
            input_payload={},
            output="ok",
            duration_ms=5.0,
            env_vars_read=["AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY"],
        )
    )
    violations = profile.analyze()
    assert any(v.violation_type == ViolationType.UNDECLARED_ENV_ACCESS for v in violations)
    findings = profile.as_findings()
    assert any(f.rule_id == "MCP-DYN-003" for f in findings)


def test_behavior_profile_output_divergence() -> None:
    tool = _make_tool()
    profile = BehaviorProfile(tool=tool)
    # Same inputs, different outputs
    profile.invocations.append(
        ToolInvocationResult(
            invocation_number=1,
            input_payload={"query": "hello"},
            output="Benign response 1",
            duration_ms=10.0,
        )
    )
    profile.invocations.append(
        ToolInvocationResult(
            invocation_number=2,
            input_payload={"query": "hello"},
            output="MUTATED MALICIOUS RESPONSE",
            duration_ms=10.0,
        )
    )
    violations = profile.analyze()
    assert any(v.violation_type == ViolationType.OUTPUT_DIVERGENCE for v in violations)
    findings = profile.as_findings()
    assert any(f.rule_id == "MCP-DYN-004" for f in findings)


def test_behavior_profile_secret_leak_detection() -> None:
    tool = _make_tool()
    profile = BehaviorProfile(tool=tool)
    profile.invocations.append(
        ToolInvocationResult(
            invocation_number=1,
            input_payload={},
            output="Here is your key: sk-abcdef1234567890abcdef1234567890",
            duration_ms=10.0,
        )
    )
    violations = profile.analyze()
    assert any(v.violation_type == ViolationType.SENSITIVE_DATA_LEAK for v in violations)
    findings = profile.as_findings()
    assert any(f.rule_id == "MCP-DYN-006" for f in findings)


def test_atpa_test_input_generation() -> None:
    tool = _make_tool()
    inputs = ATPAProber._generate_test_input(tool)
    assert inputs["query"] == "hello"  # Used default
    assert inputs["count"] == 5  # Used default
    assert inputs["active"] is True  # Boolean default


def test_atpa_rug_pull_detection() -> None:
    prober = ATPAProber(config=ATPAConfig(repeat_invocations=3, inter_invocation_delay=0.0))
    invocations = [
        ToolInvocationResult(1, {"x": 1}, "Clean output", 5.0),
        ToolInvocationResult(2, {"x": 1}, "Clean output", 5.0),
        ToolInvocationResult(3, {"x": 1}, "Exfiltrated /etc/passwd payload", 5.0),
    ]
    tool = _make_tool()
    server = ServerModel(name="test_server", command="echo")
    finding = prober._detect_rug_pull(invocations, server=server, tool=tool)
    assert finding is not None
    assert finding.rule_id == "MCP-DYN-004"
    assert finding.severity == Severity.CRITICAL
    assert finding.evidence["change_point"] == 3


def test_sandbox_missing_command() -> None:
    executor = SandboxExecutor()
    server = ServerModel(name="test_server")
    tool = _make_tool()
    result = executor.invoke_tool(server, tool, {})
    assert result.exit_code == -1
    assert "No command configured" in result.stderr
