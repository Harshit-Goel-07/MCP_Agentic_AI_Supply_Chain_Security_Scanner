import { useEffect, useState } from "react";
import { ArrowLeft } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { StatusBadge } from "../components/ui/Badges";
import { PageSkeleton } from "../components/ui/StateViews";

interface VersionEntry {
  id: string;
  version_number: number;
  fingerprint: string;
  change_type: string;
  description: string;
  input_schema: Record<string, unknown>;
  source_attribution: string;
  created_at: string;
}

interface ToolVersionPayload {
  tool: {
    tool_id: string;
    server_id: string;
    server_name: string | null;
    name: string;
    current_version: number;
    status: string;
  };
  versions: VersionEntry[];
}

export function ToolVersionHistoryPage() {
  const { toolId } = useParams<{ toolId: string }>();
  const [data, setData] = useState<ToolVersionPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!toolId) return;
    (async () => {
      try {
        const res = await apiRequest<ToolVersionPayload>(`/api/v1/inventory/tools/${toolId}/versions`);
        setData(res);
      } catch (err) {
        setError(err instanceof ApiError ? err.detail : "Failed to load version history.");
      } finally {
        setLoading(false);
      }
    })();
  }, [toolId]);

  if (loading) return <PageSkeleton rows={4} />;
  if (!data) return <div role="alert" className="alert alert-error">{error || "Tool not found."}</div>;

  const latest = data.versions[0];
  const previous = data.versions[1];

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Tool Version History: {data.tool.name}</h1>
          <p className="page-desc">
            Server:{" "}
            <Link to={`/inventory/servers/${data.tool.server_id}`}>
              {data.tool.server_name || data.tool.server_id}
            </Link>{" "}
            &middot; Current: v{data.tool.current_version} <StatusBadge status={data.tool.status} />
          </p>
        </div>
        <Link to="/inventory/tools" className="btn">
          <ArrowLeft size={14} /> Back to Tools
        </Link>
      </div>

      {latest && previous && (
        <div className="card" style={{ marginBottom: 18 }}>
          <h2 className="card-title">Latest Change Comparison (v{previous.version_number} &rarr; v{latest.version_number})</h2>
          <div className="charts-grid" style={{ marginBottom: 0, marginTop: 12 }}>
            <div style={{ padding: 12, borderRadius: 8, background: "var(--surface-elevated)", border: "1px solid var(--border)" }}>
              <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
                Previous (v{previous.version_number} · <code>{previous.fingerprint.slice(0, 12)}</code>)
              </div>
              <p style={{ marginTop: 0 }}>{previous.description || "(empty description)"}</p>
              <pre className="mono" style={{ fontSize: 11.5, overflowX: "auto", margin: 0 }}>
                {JSON.stringify(previous.input_schema, null, 2)}
              </pre>
            </div>
            <div style={{ padding: 12, borderRadius: 8, background: "var(--surface-elevated)", border: "1px solid var(--accent)" }}>
              <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
                Current (v{latest.version_number} · <code>{latest.fingerprint.slice(0, 12)}</code>)
              </div>
              <p style={{ marginTop: 0 }}>{latest.description || "(empty description)"}</p>
              <pre className="mono" style={{ fontSize: 11.5, overflowX: "auto", margin: 0 }}>
                {JSON.stringify(latest.input_schema, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}

      {data.versions.map((v) => (
        <div className="card" key={v.id} style={{ marginBottom: 12 }}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <div className="row">
              <strong>v{v.version_number}</strong>
              <StatusBadge status={v.change_type} />
              <span className="muted" style={{ fontSize: 12.5 }}>{v.source_attribution}</span>
            </div>
            <div className="muted" style={{ fontSize: 12 }}>
              <code className="mono">{v.fingerprint.slice(0, 16)}</code> &middot; {new Date(v.created_at).toLocaleString()}
            </div>
          </div>
          <p style={{ marginTop: 10 }}>{v.description || <em className="muted">(empty description)</em>}</p>
          <pre className="mono" style={{ fontSize: 12, overflowX: "auto", margin: 0 }}>
            {JSON.stringify(v.input_schema, null, 2)}
          </pre>
        </div>
      ))}
    </div>
  );
}
