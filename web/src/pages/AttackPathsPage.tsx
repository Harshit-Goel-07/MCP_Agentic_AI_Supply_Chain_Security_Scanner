import { useEffect, useMemo, useState } from "react";
import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { AlertTriangle, Network } from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { SeverityBadge } from "../components/ui/Badges";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";
import { useAuth } from "../context/AuthContext";

interface GraphNodeData {
  id: string;
  kind: "server" | "tool";
  label: string;
  server?: string;
  client?: string;
  transport?: string;
  capabilities?: string[];
  role?: string;
  description?: string;
  risk_score?: number | null;
}

interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  kind: "owns" | "flow";
  cross_server: boolean;
}

interface ToxicChain {
  id: string;
  flow_type: string;
  severity: string;
  confidence: number;
  path_status: string;
  required_permissions: string[];
  assumptions: string[];
  data_format_compatible: boolean;
  path: Array<{ tool: string; capability: string }>;
}

interface AttackPathsPayload {
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  chains: ToxicChain[];
  disclaimer: string;
}

export function AttackPathsPage() {
  const { user } = useAuth();
  const [data, setData] = useState<AttackPathsPayload | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNodeData | null>(null);
  const [selectedChain, setSelectedChain] = useState<ToxicChain | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const res = await apiRequest<AttackPathsPayload>("/api/v1/inventory/attack-paths");
        setData(res);
        if (res.chains.length > 0) setSelectedChain(res.chains[0]);
      } catch (err) {
        setError(err instanceof ApiError ? err.detail : "Failed to load attack path graph.");
      } finally {
        setLoading(false);
      }
    })();
  }, [user?.org_id]);

  const { flowNodes, flowEdges } = useMemo(() => {
    if (!data) return { flowNodes: [] as Node[], flowEdges: [] as Edge[] };
    const servers = data.nodes.filter((n) => n.kind === "server");
    const tools = data.nodes.filter((n) => n.kind === "tool");

    const fNodes: Node[] = [];
    servers.forEach((srv, idx) => {
      fNodes.push({
        id: srv.id,
        position: { x: 40, y: 60 + idx * 140 },
        data: { label: `Server: ${srv.label}` },
        style: {
          background: "var(--surface-elevated)",
          color: "var(--text)",
          border: "1px solid var(--accent)",
          borderRadius: 10,
          padding: 10,
          fontWeight: 600,
          width: 190,
        },
      });
    });

    tools.forEach((tool, idx) => {
      const col = tool.role === "sink" ? 560 : tool.role === "source" || tool.role === "source_sink" ? 300 : 320;
      const borderColor =
        tool.role === "sink"
          ? "#e11d48"
          : tool.role === "source" || tool.role === "source_sink"
            ? "#f59e0b"
            : "var(--border-strong)";
      fNodes.push({
        id: tool.id,
        position: { x: col, y: 40 + idx * 105 },
        data: { label: `${tool.label} (${tool.role || "tool"})` },
        style: {
          background: "var(--surface)",
          color: "var(--text)",
          border: `2px solid ${borderColor}`,
          borderRadius: 10,
          padding: 10,
          width: 210,
          fontSize: 12.5,
        },
      });
    });

    const fEdges: Edge[] = data.edges
      .filter((e) => e.source !== e.target)
      .map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        type: "smoothstep",
        animated: e.kind === "flow",
        label: e.kind === "flow" ? (e.cross_server ? "cross-server flow" : "flow") : undefined,
        markerEnd: { type: MarkerType.ArrowClosed },
        style: {
          stroke: e.kind === "flow" ? (e.cross_server ? "#e11d48" : "#f59e0b") : "#64748b",
          strokeDasharray: e.kind === "flow" ? "5 4" : undefined,
          strokeWidth: e.kind === "flow" ? 2 : 1.2,
        },
      }));
    return { flowNodes: fNodes, flowEdges: fEdges };
  }, [data]);

  if (loading) return <PageSkeleton rows={5} />;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Attack Path Analysis</h1>
          <p className="page-desc">
            Interactive capability graph showing servers, tools, sensitive-data sources, egress sinks, and inferred multi-tool paths.
          </p>
        </div>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      <div className="alert alert-info" style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <AlertTriangle size={16} />
        <span>
          {data?.disclaimer ||
            "Static capability graph inference identifies potential or reachable paths; it does not prove a real runtime exploit."}
        </span>
      </div>

      {!data || data.nodes.length === 0 ? (
        <div className="card">
          <EmptyState
            title="No inventory graph available"
            description="Register MCP servers or sync a local agent to visualize tool capabilities and potential cross-server paths."
            icon={<Network size={28} />}
          />
        </div>
      ) : (
        <div className="split-grid">
          <div className="card" style={{ padding: 0, overflow: "hidden", height: 540 }}>
            <ReactFlow
              nodes={flowNodes}
              edges={flowEdges}
              fitView
              onNodeClick={(_ev, node) => {
                const match = data.nodes.find((n) => n.id === node.id) || null;
                setSelectedNode(match);
              }}
            >
              <Background gap={18} size={1} />
              <Controls />
            </ReactFlow>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="card">
              <h2 className="card-title">Node Inspector</h2>
              {selectedNode ? (
                <div style={{ fontSize: 13 }}>
                  <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 4 }}>{selectedNode.label}</div>
                  <div className="muted" style={{ marginBottom: 8 }}>
                    Kind: <code>{selectedNode.kind}</code>
                    {selectedNode.server ? ` · Server: ${selectedNode.server}` : ""}
                    {selectedNode.role ? ` · Role: ${selectedNode.role}` : ""}
                    {selectedNode.transport ? ` · Transport: ${selectedNode.transport}` : ""}
                    {selectedNode.risk_score !== undefined && selectedNode.risk_score !== null
                      ? ` · Risk: ${selectedNode.risk_score}/100`
                      : ""}
                  </div>
                  {selectedNode.description && <p>{selectedNode.description}</p>}
                  {selectedNode.capabilities && selectedNode.capabilities.length > 0 && (
                    <div className="row" style={{ gap: 6, marginBottom: 10 }}>
                      {selectedNode.capabilities.map((c) => (
                        <span key={c} className="badge badge-teal">{c}</span>
                      ))}
                    </div>
                  )}
                  {(() => {
                    const relatedEdges = (data?.edges || []).filter(
                      (e) => e.kind === "flow" && (e.source === selectedNode.id || e.target === selectedNode.id)
                    );
                    if (relatedEdges.length === 0) return null;
                    return (
                      <div style={{ marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--border)" }}>
                        <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 4 }}>
                          Contextual Flow Evidence ({relatedEdges.length})
                        </div>
                        {relatedEdges.map((re) => (
                          <div key={re.id} className="mono muted" style={{ fontSize: 11.5 }}>
                            {re.source.replace("tool:", "")} → {re.target.replace("tool:", "")}
                            {re.cross_server ? " [cross-server]" : ""}
                          </div>
                        ))}
                      </div>
                    );
                  })()}
                </div>
              ) : (
                <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                  Click any server or tool node in the graph to inspect its capabilities and role.
                </p>
              )}
            </div>

            <div className="card">
              <h2 className="card-title">Potential Toxic-Flow Paths ({data.chains.length})</h2>
              {data.chains.length === 0 ? (
                <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                  No multi-tool exfiltration paths inferred across current inventory.
                </p>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {data.chains.map((ch) => (
                    <button
                      key={ch.id}
                      type="button"
                      onClick={() => setSelectedChain(ch)}
                      style={{
                        textAlign: "left",
                        padding: 12,
                        borderRadius: 10,
                        border:
                          selectedChain?.id === ch.id
                            ? "1px solid var(--accent)"
                            : "1px solid var(--border)",
                        background: "var(--surface-elevated)",
                        color: "var(--text)",
                        cursor: "pointer",
                      }}
                    >
                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                        <SeverityBadge severity={ch.severity} />
                        <span className="badge badge-neutral">
                          {ch.path_status} · {Math.round(ch.confidence * 100)}%
                        </span>
                      </div>
                      <div className="mono" style={{ fontSize: 12 }}>
                        {ch.path.map((s) => s.tool).join(" -> ")}
                      </div>
                    </button>
                  ))}
                </div>
              )}

              {selectedChain && (
                <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--border)", fontSize: 12.5 }}>
                  <div><strong>Flow Type:</strong> {selectedChain.flow_type}</div>
                  <div><strong>Validation Status:</strong> <code>{selectedChain.path_status}</code> (static inference)</div>
                  {selectedChain.required_permissions.length > 0 && (
                    <div><strong>Required Permissions:</strong> {selectedChain.required_permissions.join(", ")}</div>
                  )}
                  {selectedChain.assumptions.length > 0 && (
                    <div><strong>Assumptions:</strong> {selectedChain.assumptions.join("; ")}</div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
