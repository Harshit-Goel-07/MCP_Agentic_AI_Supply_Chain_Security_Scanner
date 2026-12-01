"""Export the capability graph as a Mermaid diagram for docs/reports."""

from __future__ import annotations

import networkx as nx


def graph_to_mermaid(graph: nx.DiGraph) -> str:
    """Render a directed capability graph with clear visual hierarchy, tiered subgraphs, and readable flow."""

    if not graph.nodes:
        return ""

    connected_nodes = set()
    for u, v in graph.edges():
        connected_nodes.add(u)
        connected_nodes.add(v)

    target_nodes = connected_nodes if connected_nodes else set(graph.nodes)
    if not target_nodes:
        return ""

    lines = [
        "flowchart LR",
        "    classDef sensitive fill:#451a03,stroke:#f97316,stroke-width:2px,color:#fed7aa",
        "    classDef egress fill:#4c0519,stroke:#f43f5e,stroke-width:2px,color:#fecdd3",
        "    classDef untrusted fill:#172554,stroke:#3b82f6,stroke-width:2px,color:#bfdbfe",
        "    classDef write fill:#3b0764,stroke:#a855f7,stroke-width:2px,color:#e9d5ff",
        "    classDef normal fill:#1e293b,stroke:#475569,stroke-width:1px,color:#cbd5e1",
        "    classDef tier fill:#0a101f,stroke:#1e293b,stroke-width:1px,color:#94a3b8,stroke-dasharray: 4 4",
    ]

    node_ids: dict[str, str] = {}
    node_classes: dict[str, str] = {}

    for idx, node in enumerate(sorted(target_nodes)):
        node_id = f"node_{idx}"
        node_ids[node] = node_id
        caps = graph.nodes[node].get("capabilities", [])

        if "READ_SENSITIVE" in caps:
            node_classes[node_id] = "sensitive"
        elif "READ_UNTRUSTED" in caps:
            node_classes[node_id] = "untrusted"
        elif "WRITE_STATE" in caps and "EGRESS" not in caps and "EXECUTE" not in caps:
            node_classes[node_id] = "write"
        elif "EGRESS" in caps:
            node_classes[node_id] = "egress"
        elif "EXECUTE" in caps or "WRITE_STATE" in caps:
            node_classes[node_id] = "write"
        else:
            node_classes[node_id] = "normal"

    servers = {graph.nodes[n].get("server", "server") for n in target_nodes}

    def render_node(node: str) -> str:
        nid = node_ids[node]
        caps = graph.nodes[node].get("capabilities", [])
        tool_name = node.split("::")[-1] if "::" in node else node
        server_name = graph.nodes[node].get("server", "")

        cls = node_classes.get(nid, "normal")
        icon = {
            "sensitive": "🔒",
            "untrusted": "📥",
            "write": "⚡",
            "egress": "🌐",
            "normal": "🔧",
        }.get(cls, "🔧")

        cap_text = f"[{' | '.join(caps)}]" if caps else ""
        if len(servers) > 1 and server_name:
            label = f"<b>{icon} {tool_name}</b><br/><small>{server_name}</small><br/><code>{cap_text}</code>"
        else:
            label = f"<b>{icon} {tool_name}</b><br/><code>{cap_text}</code>"
        return f'        {nid}["{label}"]'

    tier_subgraphs: list[str] = []

    if len(servers) > 1:
        # Multi-server setup: group nodes by Server
        for s_idx, sname in enumerate(sorted(servers)):
            sg_id = f"server_{s_idx}"
            tier_subgraphs.append(sg_id)
            lines.append(f'    subgraph {sg_id} ["🖥️ Server: {sname}"]')
            for node in sorted(target_nodes):
                if graph.nodes[node].get("server") == sname:
                    lines.append(render_node(node))
            lines.append("    end")
    else:
        # Single-server setup: tier logically into Ingress, Operations, and Egress
        ingress = [
            n for n in target_nodes if node_classes.get(node_ids[n]) in ("sensitive", "untrusted")
        ]
        ops = [n for n in target_nodes if node_classes.get(node_ids[n]) == "write"]
        egress = [n for n in target_nodes if node_classes.get(node_ids[n]) in ("egress", "normal")]

        if ingress:
            lines.append('    subgraph TIER_INGRESS ["📥 Data Sources & Ingress"]')
            tier_subgraphs.append("TIER_INGRESS")
            for n in sorted(ingress):
                lines.append(render_node(n))
            lines.append("    end")

        if ops:
            lines.append('    subgraph TIER_OPS ["⚡ State & Local Operations"]')
            tier_subgraphs.append("TIER_OPS")
            for n in sorted(ops):
                lines.append(render_node(n))
            lines.append("    end")

        if egress:
            lines.append('    subgraph TIER_EGRESS ["🌐 Egress & Network Sinks"]')
            tier_subgraphs.append("TIER_EGRESS")
            for n in sorted(egress):
                lines.append(render_node(n))
            lines.append("    end")

    # Add edges: clean arrows without repeated |Influences| text clutter, highlight cross-server
    for source, target, data in graph.edges(data=True):
        if source in node_ids and target in node_ids:
            if data.get("cross_server"):
                lines.append(f"    {node_ids[source]} ==>|🚨 Cross-Server Flow| {node_ids[target]}")
            else:
                lines.append(f"    {node_ids[source]} --> {node_ids[target]}")

    # Apply classes
    for nid, cls in node_classes.items():
        lines.append(f"    class {nid} {cls}")
    if tier_subgraphs:
        lines.append(f"    class {','.join(tier_subgraphs)} tier")

    return "\n".join(lines)
