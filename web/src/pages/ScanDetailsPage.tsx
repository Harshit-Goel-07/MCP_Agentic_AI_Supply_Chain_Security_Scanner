import { useEffect, useState } from "react";
import { Check, Copy, Download, ShieldAlert } from "lucide-react";
import { useParams } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { SeverityBadge, StatusBadge } from "../components/ui/Badges";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";

interface Finding {
  rule_id: string;
  owasp_mcp_id?: string | null;
  severity: string;
  confidence: number;
  tool?: string | null;
  server?: string | null;
  title: string;
  message: string;
  evidence: Record<string, unknown>;
}

interface ChainStep {
  tool: string;
  capability: string;
}

interface Chain {
  flow_type: string;
  severity: string;
  confidence: number;
  path_status?: string;
  required_permissions?: string[];
  assumptions?: string[];
  path: ChainStep[];
}

interface ScanResult {
  scan_id?: string;
  scanner_version: string;
  rule_catalog_version: string;
  mode: string;
  completeness: string;
  skipped_checks: string[];
  errors: string[];
  risk_score: number;
  findings: Finding[];
  chains: Chain[];
}

function remediationText(finding: Finding): string {
  if (finding.rule_id.startsWith("MCP-TP")) {
    return "Strip hidden Unicode, chat-template tokens, and imperative prompt overrides from tool descriptions before deploying.";
  }
  if (finding.rule_id.startsWith("MCP-SCOPE")) {
    return "Replace unrestricted command/path/url parameters with strict allowlists or scoped enums.";
  }
  return "Review tool permissions, restrict network egress, and verify provenance before enabling in production.";
}

export function ScanDetailsPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [tab, setTab] = useState<"findings" | "paths">("findings");
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;
    let active = true;
    (async () => {
      try {
        const res = await apiRequest<ScanResult>(`/api/v1/scans/${scanId}`);
        if (active) {
          setScan(res);
          if (res.findings.length > 0) setSelectedFinding(res.findings[0]);
        }
      } catch (err) {
        if (active) setError(err instanceof ApiError ? err.detail : "Failed to load scan details.");
      }
    })();
    return () => {
      active = false;
    };
  }, [scanId]);

  if (error) return <div role="alert" className="alert alert-error">{error}</div>;
  if (!scan) return <PageSkeleton rows={6} />;

  const filteredFindings =
    sevFilter === "all" ? scan.findings : scan.findings.filter((f) => f.severity === sevFilter);

  const sevCounts = scan.findings.reduce<Record<string, number>>((acc, f) => {
    const k = f.severity.toLowerCase();
    acc[k] = (acc[k] || 0) + 1;
    return acc;
  }, {});

  const copyRem = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Scan Report</h1>
          <p className="page-desc">
            Scan <code className="mono">{scanId}</code> &middot; Scanner v{scan.scanner_version} &middot; Catalog{" "}
            <code className="mono">{scan.rule_catalog_version || "default"}</code> &middot; Mode:{" "}
            <strong>{scan.mode}</strong> &middot; Completeness: <strong>{scan.completeness}</strong>
          </p>
        </div>
        <div className="row">
          {(["json", "sarif", "html", "csv"] as const).map((fmt) => (
            <a key={fmt} className="btn btn-sm" href={`/api/v1/jobs/${scanId}/report?fmt=${fmt}&download=true`}>
              <Download size={13} /> {fmt.toUpperCase()}
            </a>
          ))}
        </div>
      </div>

      {/* Summary KPIs */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-header"><span>Risk Score</span><ShieldAlert size={15} color="var(--critical)" /></div>
          <div className="kpi-num">{scan.risk_score}/100</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-header"><span>Total Findings</span></div>
          <div className="kpi-num">{scan.findings.length}</div>
          <div className="kpi-foot">
            C:{sevCounts.critical || 0} · H:{sevCounts.high || 0} · M:{sevCounts.medium || 0} · L:{sevCounts.low || 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-header"><span>Attack Paths</span></div>
          <div className="kpi-num">{scan.chains.length}</div>
          <div className="kpi-foot">Potential cross-tool flows</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-header"><span>Completeness</span></div>
          <div className="kpi-num" style={{ fontSize: 18 }}><StatusBadge status={scan.completeness} /></div>
          <div className="kpi-foot">
            {scan.skipped_checks.length > 0 ? `Skipped: ${scan.skipped_checks.join(", ")}` : "All static checks ran"}
          </div>
        </div>
      </div>

      {scan.errors.length > 0 && (
        <div className="alert alert-error">Errors: {scan.errors.join("; ")}</div>
      )}

      <div className="row" style={{ marginBottom: 14 }}>
        <button type="button" className={`btn ${tab === "findings" ? "btn-primary" : ""}`} onClick={() => setTab("findings")}>
          Findings ({scan.findings.length})
        </button>
        <button type="button" className={`btn ${tab === "paths" ? "btn-primary" : ""}`} onClick={() => setTab("paths")}>
          Cross-Tool Attack Paths ({scan.chains.length})
        </button>
      </div>

      {tab === "findings" ? (
        <div className="split-grid">
          <div className="card">
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
              <h2 className="card-title" style={{ margin: 0 }}>Findings</h2>
              <select
                aria-label="Filter findings by severity"
                value={sevFilter}
                onChange={(e) => setSevFilter(e.target.value)}
                style={{ width: "auto" }}
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            {filteredFindings.length === 0 ? (
              <EmptyState
                title="No findings match filter"
                description="No findings matched the selected severity filter for this scan."
              />
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {filteredFindings.map((f, idx) => (
                  <button
                    key={`${f.rule_id}-${idx}`}
                    type="button"
                    onClick={() => setSelectedFinding(f)}
                    style={{
                      textAlign: "left",
                      padding: 14,
                      borderRadius: 10,
                      border:
                        selectedFinding === f ? "1px solid var(--accent)" : "1px solid var(--border)",
                      background: "var(--surface-elevated)",
                      color: "var(--text)",
                      cursor: "pointer",
                    }}
                  >
                    <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                      <div className="row">
                        <SeverityBadge severity={f.severity} />
                        <code className="mono" style={{ fontSize: 12 }}>{f.rule_id}</code>
                        {f.owasp_mcp_id && <span className="badge badge-neutral">{f.owasp_mcp_id}</span>}
                      </div>
                      <span className="muted" style={{ fontSize: 12 }}>{Math.round(f.confidence * 100)}% conf.</span>
                    </div>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>{f.title}</div>
                    <div className="muted" style={{ fontSize: 12 }}>
                      Target: <code className="mono">{f.tool || f.server || "manifest"}</code>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="card">
            <h2 className="card-title">Finding Investigation</h2>
            {selectedFinding ? (
              <div style={{ fontSize: 13 }}>
                <div className="row" style={{ marginBottom: 8 }}>
                  <SeverityBadge severity={selectedFinding.severity} />
                  <code className="mono">{selectedFinding.rule_id}</code>
                  {selectedFinding.owasp_mcp_id && (
                    <span className="badge badge-neutral">{selectedFinding.owasp_mcp_id}</span>
                  )}
                </div>
                <h3 style={{ margin: "0 0 6px", fontSize: 16 }}>{selectedFinding.title}</h3>
                <p>{selectedFinding.message}</p>

                <div style={{ marginTop: 12 }}>
                  <strong>Evidence</strong>
                  <pre className="mono" style={{ fontSize: 11.5, background: "var(--surface-elevated)", padding: 10, borderRadius: 8, overflowX: "auto" }}>
                    {JSON.stringify(selectedFinding.evidence, null, 2)}
                  </pre>
                </div>

                <div style={{ marginTop: 12, padding: 12, borderRadius: 8, background: "var(--surface-elevated)", border: "1px solid var(--border)" }}>
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                    <strong>Remediation Guidance</strong>
                    <button type="button" className="btn btn-sm" onClick={() => void copyRem(remediationText(selectedFinding))}>
                      {copied ? <Check size={13} /> : <Copy size={13} />}
                      {copied ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <p className="muted" style={{ margin: 0 }}>{remediationText(selectedFinding)}</p>
                </div>
              </div>
            ) : (
              <p className="muted">Select a finding on the left to inspect evidence and remediation steps.</p>
            )}
          </div>
        </div>
      ) : (
        <div className="card">
          {scan.chains.length === 0 ? (
            <EmptyState
              title="No cross-tool attack paths detected"
              description="No sensitive/untrusted source to external egress path was inferred for this scan."
            />
          ) : (
            scan.chains.map((ch, idx) => (
              <div
                key={idx}
                style={{
                  padding: 14,
                  borderRadius: 10,
                  border: "1px solid var(--border)",
                  background: "var(--surface-elevated)",
                  marginBottom: 12,
                }}
              >
                <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                  <div className="row">
                    <SeverityBadge severity={ch.severity} />
                    <strong>{ch.flow_type}</strong>
                  </div>
                  <span className="badge badge-neutral">
                    {ch.path_status === "validated"
                      ? "Validated (Runtime Sandbox)"
                      : "Potential (Inferred from Static Capabilities)"}
                  </span>
                </div>
                <div className="mono" style={{ fontSize: 13 }}>
                  {ch.path.map((s) => `${s.tool} [${s.capability}]`).join("  ->  ")}
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
