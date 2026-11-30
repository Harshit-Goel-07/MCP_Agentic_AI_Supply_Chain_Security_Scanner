"""Dynamic behavioral analysis (ATPA): sandbox-based runtime testing of MCP tools.

This package provides the frontier capability that static analysis cannot: detecting tools
that behave differently at runtime than their descriptions claim, including:

- **Rug-pull / time-bomb** tools that mutate behavior after N invocations.
- **Conditional poisoning** tools that only exfiltrate when certain env vars exist.
- **Behavioral drift** tools whose outputs diverge from expected patterns.
"""

from mcpscan.dynamic.sandbox import SandboxExecutor
from mcpscan.dynamic.atpa import ATPAProber
from mcpscan.dynamic.profiles import BehaviorProfile, ProfileViolation

__all__ = ["SandboxExecutor", "ATPAProber", "BehaviorProfile", "ProfileViolation"]
