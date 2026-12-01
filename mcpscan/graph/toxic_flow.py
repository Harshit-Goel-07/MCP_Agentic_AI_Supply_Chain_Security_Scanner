"""Search the capability graph for toxic data flows.

A toxic flow is a path where sensitive/untrusted data can reach an egress-capable sink. Chains
that cross server boundaries are the highest-signal finding: two individually-benign servers
combine into an exfiltration primitive.
"""

from __future__ import annotations

import networkx as nx

from mcpscan.config import Severity
from mcpscan.models import Capability, Chain, ChainStep, ToolModel


def _cap_lookup(tools: list[ToolModel]) -> dict[str, list[Capability]]:
    return {t.qualified_name: t.capabilities for t in tools}


def find_toxic_flows(
    graph: nx.DiGraph,
    tools: list[ToolModel],
    *,
    max_hops: int = 4,
    egress_allowed: bool = True,
) -> list[Chain]:
    """Return toxic flows from sensitive/untrusted sources to egress sinks.

    Models required permissions, shared agent context, data format compatibility, and egress policy
    to label each path as ``potential`` or ``reachable`` (never ``validated`` without runtime proof).
    """

    caps = _cap_lookup(tools)
    tool_map = {t.qualified_name: t for t in tools}
    sources = [
        name
        for name, c in caps.items()
        if {Capability.READ_SENSITIVE, Capability.READ_UNTRUSTED}.intersection(c)
    ]
    sinks = [name for name, c in caps.items() if Capability.EGRESS in c]

    chains: list[Chain] = []
    seen: set[tuple[str, ...]] = set()

    for source in sources:
        if source not in graph:
            continue
        for sink in sinks:
            if sink not in graph or source == sink:
                continue
            try:
                paths = nx.all_simple_paths(graph, source, sink, cutoff=max_hops)
            except nx.NodeNotFound:
                continue
            for path in paths:
                key = tuple(path)
                if key in seen:
                    continue
                seen.add(key)
                chains.append(
                    _build_chain(
                        path,
                        caps,
                        graph,
                        tool_map=tool_map,
                        egress_allowed=egress_allowed,
                    )
                )

    # Highest severity / shortest chains first.
    chains.sort(key=lambda c: (-c.severity.rank, len(c.path)))
    return chains


def _is_format_compatible(sink_tool: ToolModel | None) -> bool:
    """Check whether the sink accepts string/object/freeform text payloads."""
    if sink_tool is None or not sink_tool.input_schema:
        return True
    props = sink_tool.input_schema.get("properties")
    if not isinstance(props, dict) or not props:
        return True
    for schema in props.values():
        if isinstance(schema, dict) and schema.get("type") in {"string", "object", None}:
            return True
    return False


def _build_chain(
    path: list[str],
    caps: dict[str, list[Capability]],
    graph: nx.DiGraph,
    *,
    tool_map: dict[str, ToolModel] | None = None,
    egress_allowed: bool = True,
) -> Chain:
    servers = {graph.nodes[node].get("server") for node in path}
    cross_server = len(servers) > 1
    steps = [
        ChainStep(tool=node, capability=_primary_capability(caps.get(node, []))) for node in path
    ]
    has_sensitive = any(Capability.READ_SENSITIVE in caps.get(n, []) for n in path)
    if cross_server and has_sensitive:
        severity = Severity.CRITICAL
    elif cross_server or has_sensitive:
        severity = Severity.HIGH
    else:
        severity = Severity.MEDIUM

    sink_tool = tool_map.get(path[-1]) if tool_map else None
    format_ok = _is_format_compatible(sink_tool)
    perms = sorted({c.value for n in path for c in caps.get(n, [])})
    assumptions = ["shared_agent_context"]
    if egress_allowed:
        assumptions.append("egress_policy_unrestricted")
    else:
        assumptions.append("egress_policy_restricted")
    if format_ok:
        assumptions.append("data_format_compatible")

    path_status = "reachable" if (egress_allowed and format_ok) else "potential"
    return Chain(
        flow_type="cross_server_exfil" if cross_server else "intra_server_exfil",
        severity=severity,
        confidence=0.85 if (cross_server and format_ok) else 0.65,
        path=steps,
        path_status=path_status,
        required_permissions=perms,
        assumptions=assumptions,
        data_format_compatible=format_ok,
    )


def _primary_capability(capabilities: list[Capability]) -> Capability:
    for preferred in (
        Capability.READ_SENSITIVE,
        Capability.EGRESS,
        Capability.EXECUTE,
        Capability.READ_UNTRUSTED,
        Capability.WRITE_STATE,
    ):
        if preferred in capabilities:
            return preferred
    return Capability.READ_UNTRUSTED
