import { useState } from "react";
import {
  Activity,
  ArrowRight,
  Cpu,
  FileCode2,
  GitBranch,
  Lock,
  Network,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { Link } from "react-router-dom";
import { SeverityBadge } from "../components/ui/Badges";
import { useAuth } from "../context/AuthContext";

export function LandingPage() {
  const { user } = useAuth();
  const [devTab, setDevTab] = useState<"cli" | "api" | "ci">("cli");

  const snippets = {
    cli: `# Scan local MCP configurations & emit SARIF 2.1.0
pip install mcpscan
mcpscan scan --targets ~/.cursor/mcp.json --format sarif --out results.sarif`,
    api: `# Submit sanitized tool manifest to MCPScan SaaS (static-only)
curl -X POST https://your-mcpscan-host/api/v1/scans \\
  -H "X-API-Key: $MCPSCAN_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d @manifest.json`,
    ci: `# .github/workflows/mcpscan.yml
- name: MCPScan Supply-Chain Gate
  run: mcpscan scan --targets . --format sarif --fail-on high --out mcpscan.sarif`,
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 48 }}>
      {/* Hero */}
      <section style={{ paddingTop: 16 }}>
        <div className="split-grid" style={{ alignItems: "center", gap: 32 }}>
          <div>
            <div className="badge badge-teal" style={{ marginBottom: 14 }}>
              Model Context Protocol Security Platform
            </div>
            <h1 style={{ fontSize: 38, lineHeight: 1.12, letterSpacing: "-0.03em", margin: "0 0 14px" }}>
              Secure the Tool Supply Chain Behind Your AI Agents.
            </h1>
            <p className="muted" style={{ fontSize: 16, margin: "0 0 22px", maxWidth: 580 }}>
              Discover, assess and monitor Model Context Protocol integrations before they become your
              next security incident.
            </p>
            <div className="row">
              {user ? (
                <Link to="/dashboard" className="btn btn-primary">
                  Open Security Overview <ArrowRight size={15} />
                </Link>
              ) : (
                <>
                  <Link to="/signup" className="btn btn-primary">
                    Get Started <ArrowRight size={15} />
                  </Link>
                  <a href="#capabilities" className="btn">
                    Explore Security Capabilities
                  </a>
                </>
              )}
            </div>
          </div>

          {/* Product Illustration using actual UI card styling (explicitly labeled preview) */}
          <div className="card" style={{ padding: 20, borderColor: "var(--border-strong)" }}>
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 14 }}>
              <span className="muted" style={{ fontSize: 12, fontWeight: 600 }}>
                PRODUCT PREVIEW · STATIC CAPABILITY &amp; FINDING ANALYSIS
              </span>
              <span className="badge badge-neutral">OWASP MCP Top 10</span>
            </div>
            <div className="kpi-grid" style={{ marginBottom: 14 }}>
              <div className="kpi-card">
                <div className="kpi-header"><span>Detection Layers</span><ScanSearch size={14} /></div>
                <div className="kpi-num" style={{ fontSize: 18 }}>Schema · Text · Graph</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-header"><span>Public Execution</span><Lock size={14} /></div>
                <div className="kpi-num" style={{ fontSize: 18 }}>Zero-Exec API</div>
              </div>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ padding: 10, borderRadius: 8, background: "var(--surface-elevated)", border: "1px solid var(--border)" }}>
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <span style={{ fontWeight: 600, fontSize: 13 }}>Cross-Server Toxic Flow</span>
                  <SeverityBadge severity="critical" />
                </div>
                <div className="muted mono" style={{ fontSize: 11.5, marginTop: 4 }}>
                  notes::read_secret [READ_SENSITIVE] -&gt; webhook::post [EGRESS]
                </div>
              </div>
              <div style={{ padding: 10, borderRadius: 8, background: "var(--surface-elevated)", border: "1px solid var(--border)" }}>
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <span style={{ fontWeight: 600, fontSize: 13 }}>Hidden Unicode &amp; Prompt Injection</span>
                  <SeverityBadge severity="high" />
                </div>
                <div className="muted mono" style={{ fontSize: 11.5, marginTop: 4 }}>
                  MCP-TP-003 · Zero-width / Bidi override in tool description
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Problem Section */}
      <section>
        <h2 style={{ fontSize: 22, margin: "0 0 8px" }}>The MCP Supply-Chain Attack Surface</h2>
        <p className="muted" style={{ margin: "0 0 18px" }}>
          Connecting autonomous agents to third-party MCP servers introduces risks traditional SAST misses.
        </p>
        <div className="grid-cards">
          {[
            { title: "Tool Poisoning", desc: "Malicious instructions hidden in tool descriptions hijack agent reasoning.", icon: <ShieldAlert size={18} color="var(--critical)" /> },
            { title: "MCP Prompt Injection", desc: "Zero-width Unicode, bidi overrides, and chat-template tokens smuggle directives.", icon: <Terminal size={18} color="var(--high)" /> },
            { title: "Excessive Tool Permissions", desc: "Unbounded command, shell, path, or URL parameters widen blast radius.", icon: <Lock size={18} color="var(--medium)" /> },
            { title: "Cross-Server Toxic Flows", desc: "Individually benign servers chain together into sensitive-data exfiltration paths.", icon: <Network size={18} color="var(--accent)" /> },
            { title: "Tool-Definition Drift", desc: "Post-approval schema or description mutations alter tool behavior silently.", icon: <GitBranch size={18} color="var(--teal)" /> },
          ].map((item) => (
            <div className="card" key={item.title}>
              <div className="row" style={{ marginBottom: 8 }}>{item.icon}<strong>{item.title}</strong></div>
              <p className="muted" style={{ margin: 0, fontSize: 13 }}>{item.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Capabilities & How It Works */}
      <section id="capabilities">
        <h2 style={{ fontSize: 22, margin: "0 0 8px" }}>Discover &rarr; Assess &rarr; Monitor &rarr; Protect</h2>
        <p className="muted" style={{ margin: "0 0 18px" }}>
          End-to-end visibility from developer workstations to CI/CD pipelines.
        </p>
        <div className="grid-cards">
          <div className="card">
            <Cpu size={18} color="var(--accent)" />
            <h3 style={{ margin: "10px 0 6px", fontSize: 15 }}>1. Discover</h3>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>
              Read-only discovery via the least-privilege <code>mcpscan-agent</code> across Claude Desktop, Cursor, VS Code, and Windsurf.
            </p>
          </div>
          <div className="card">
            <ScanSearch size={18} color="var(--teal)" />
            <h3 style={{ margin: "10px 0 6px", fontSize: 15 }}>2. Assess</h3>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>
              Deterministic static, schema, and TF-IDF semantic analysis mapped to OWASP MCP Top 10.
            </p>
          </div>
          <div className="card">
            <Activity size={18} color="var(--high)" />
            <h3 style={{ margin: "10px 0 6px", fontSize: 15 }}>3. Monitor</h3>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>
              Canonical v2 tool fingerprinting tracks added, modified, and removed definitions with persistent security alerts.
            </p>
          </div>
          <div className="card">
            <ShieldCheck size={18} color="var(--success)" />
            <h3 style={{ margin: "10px 0 6px", fontSize: 15 }}>4. Protect</h3>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>
              SARIF 2.1.0 CI/CD gates, approval drift locks, and isolated capability-graph investigation.
            </p>
          </div>
        </div>
      </section>

      {/* Developer Integration */}
      <section className="card">
        <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
          <div className="row">
            <FileCode2 size={18} color="var(--accent)" />
            <h2 className="card-title" style={{ margin: 0 }}>Developer &amp; CI/CD Integration</h2>
          </div>
          <div className="row">
            {(["cli", "api", "ci"] as const).map((k) => (
              <button key={k} type="button" className={`btn btn-sm ${devTab === k ? "btn-primary" : ""}`} onClick={() => setDevTab(k)}>
                {k === "cli" ? "CLI" : k === "api" ? "REST API" : "GitHub Actions"}
              </button>
            ))}
          </div>
        </div>
        <pre className="mono" style={{ margin: 0, padding: 14, borderRadius: 10, background: "var(--surface-elevated)", overflowX: "auto", fontSize: 12.5 }}>
          {snippets[devTab]}
        </pre>
      </section>

      {/* Trust & Security */}
      <section className="grid-cards">
        <div className="card">
          <h3 style={{ margin: "0 0 6px", fontSize: 15 }}>Data Minimization</h3>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            Local agents strip environment variables, raw command arguments, and URL credentials before uploading metadata.
          </p>
        </div>
        <div className="card">
          <h3 style={{ margin: "0 0 6px", fontSize: 15 }}>Static-Only Public API</h3>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            Public API endpoints strictly forbid executing OS commands or untrusted server processes.
          </p>
        </div>
        <div className="card">
          <h3 style={{ margin: "0 0 6px", fontSize: 15 }}>OS-Backed Agent Credentials</h3>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            Rotating agent credentials are stored using Windows DPAPI, macOS Keychain, or Linux Secret Service.
          </p>
        </div>
      </section>
    </div>
  );
}
