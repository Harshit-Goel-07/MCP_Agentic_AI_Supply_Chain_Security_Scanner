import { useEffect, useState } from "react";
import { BookOpen } from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { SeverityBadge } from "../components/ui/Badges";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";

interface RuleItem {
  id: string;
  title: string;
  owasp_mcp_id?: string | null;
  severity: string;
  description: string;
  remediation?: string | null;
}

export function RulesPage() {
  const [version, setVersion] = useState("");
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const res = await apiRequest<{ catalog_version: string; rules: RuleItem[] }>("/api/v1/rules");
        setVersion(res.catalog_version);
        setRules(res.rules || []);
      } catch (err) {
        setError(err instanceof ApiError ? err.detail : "Failed to load rule catalog.");
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  if (loading) return <PageSkeleton rows={6} />;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Policies &amp; Detection Rules</h1>
          <p className="page-desc">
            Active OWASP MCP Top 10 rule catalog (version <code>{version || "default"}</code>) enforced across CLI, API, and Agent scans.
          </p>
        </div>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      <div className="card">
        {rules.length === 0 ? (
          <EmptyState
            title="No rules loaded"
            description="The rule catalog could not be retrieved."
            icon={<BookOpen size={26} />}
          />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Rule ID</th>
                  <th>OWASP</th>
                  <th>Severity</th>
                  <th>Title &amp; Description</th>
                  <th>Remediation</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td><code className="mono">{r.id}</code></td>
                    <td>{r.owasp_mcp_id || "—"}</td>
                    <td><SeverityBadge severity={r.severity} /></td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{r.title}</div>
                      <div className="muted" style={{ fontSize: 12 }}>{r.description}</div>
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>{r.remediation || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
