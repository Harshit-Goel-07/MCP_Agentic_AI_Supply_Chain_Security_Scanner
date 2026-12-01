import { useEffect, useState } from "react";
import {
  Activity,
  Check,
  CheckCircle2,
  Circle,
  Copy,
  KeyRound,
  Lock,
  ScanSearch,
  Server,
  Shield,
  Terminal,
} from "lucide-react";
import { Link } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { PageSkeleton } from "../components/ui/StateViews";
import { useToast } from "../components/ui/ToastContext";
import { useAuth } from "../context/AuthContext";

interface OnboardingProgress {
  scansCount: number;
  serversCount: number;
  connectedAgents: number;
  toolsCount: number;
  alertsCount: number;
}

function CopyCommand({ label, command }: { label: string; command: string }) {
  const { pushToast } = useToast();
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      pushToast(`Copied ${label}`, "success");
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      pushToast("Clipboard unavailable in this browser context", "error");
    }
  }

  return (
    <div style={{ marginTop: 8 }}>
      <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>
        {label}
      </div>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
          background: "var(--bg-subtle)",
          border: "1px solid var(--border)",
          borderRadius: 8,
          padding: "8px 10px",
        }}
      >
        <code style={{ fontSize: 12, overflowX: "auto", whiteSpace: "nowrap" }}>{command}</code>
        <button
          type="button"
          className="btn btn-sm"
          onClick={handleCopy}
          aria-label={`Copy ${label}`}
          style={{ flexShrink: 0 }}
        >
          {copied ? <Check size={14} /> : <Copy size={14} />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
    </div>
  );
}

export function OnboardingPage() {
  const { user } = useAuth();
  const [progress, setProgress] = useState<OnboardingProgress | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const [analytics, scans, alerts] = await Promise.all([
          apiRequest<{
            kpis: {
              registered_servers: number;
              connected_agents: number;
              discovered_tools: number;
            };
          }>("/api/v1/inventory/analytics?days=30"),
          apiRequest<{ items: unknown[] }>("/api/v1/scans?limit=5"),
          apiRequest<{ items: unknown[] }>("/api/v1/alerts?limit=5"),
        ]);
        if (!active) return;
        setProgress({
          scansCount: scans.items.length,
          serversCount: analytics.kpis.registered_servers,
          connectedAgents: analytics.kpis.connected_agents,
          toolsCount: analytics.kpis.discovered_tools,
          alertsCount: alerts.items.length,
        });
      } catch (err) {
        if (!active) return;
        setError(err instanceof ApiError ? err.message : "Could not load live setup progress.");
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, []);

  if (loading) return <PageSkeleton />;

  const steps = [
    {
      id: "account",
      title: "1. Account Verified & Organization Ready",
      done: true,
      detail: `Signed in as ${user?.email ?? "user"} (${user?.role ?? "member"}) in org ${user?.org_id ?? "-"}.`,
      ctaLabel: "Organization Settings",
      ctaTo: "/settings/org",
    },
    {
      id: "scan",
      title: "2. Run Standalone Static Manifest Scan",
      done: (progress?.scansCount ?? 0) > 0,
      detail:
        "Paste an MCP tool manifest or sample fixture to detect prompt injection, secret exfiltration, and OWASP MCP Top 10 risks before deployment.",
      ctaLabel: (progress?.scansCount ?? 0) > 0 ? "View Scan History" : "Run First Scan",
      ctaTo: (progress?.scansCount ?? 0) > 0 ? "/history" : "/scans/new",
    },
    {
      id: "server",
      title: "3. Connect an Authorized MCP Server",
      done: (progress?.serversCount ?? 0) > 0,
      detail:
        "Register an authorized Streamable HTTP/SSE endpoint or paste tool definitions. Public API endpoints never execute arbitrary local shell commands.",
      ctaLabel: "Register Server",
      ctaTo: "/inventory/servers/new",
    },
    {
      id: "agent",
      title: "4. Enroll Local MCPScan Agent",
      done: (progress?.connectedAgents ?? 0) > 0,
      detail:
        "Discover local stdio/HTTP MCP client configs with explicit approval fingerprints, OS credential storage, and bounded offline buffering.",
      ctaLabel: "Enroll Agent",
      ctaTo: "/inventory/agents/enroll",
    },
    {
      id: "monitoring",
      title: "5. Continuous Monitoring & Alerting",
      done: (progress?.toolsCount ?? 0) > 0,
      detail:
        "Track v2 tool-definition drift, capability changes, and tombstones; route alerts to Email, Slack, or HMAC-signed webhooks.",
      ctaLabel: "Configure Alerts",
      ctaTo: "/alerts",
    },
  ];

  const completedCount = steps.filter((s) => s.done).length;
  const pct = Math.round((completedCount / steps.length) * 100);
  const origin = typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:8080";

  return (
    <div style={{ display: "grid", gap: 18 }}>
      <div className="card">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", gap: 16 }}>
          <div>
            <h1 style={{ marginBottom: 6 }}>Getting Started with MCPScan</h1>
            <p className="muted" style={{ maxWidth: 740 }}>
              MCPScan secures the Model Context Protocol (MCP) supply chain across static manifest analysis,
              least-privilege local agent discovery, v2 tool-drift monitoring, and optional customer-hosted
              gateway mediation.
            </p>
          </div>
          <div style={{ textAlign: "right", minWidth: 160 }}>
            <div style={{ fontSize: 24, fontWeight: 700 }}>{pct}%</div>
            <div className="muted" style={{ fontSize: 12 }}>
              {completedCount} of {steps.length} setup milestones
            </div>
          </div>
        </div>

        <div
          role="progressbar"
          aria-valuenow={pct}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label="Onboarding setup progress"
          style={{
            marginTop: 14,
            height: 8,
            borderRadius: 999,
            background: "var(--bg-subtle)",
            overflow: "hidden",
            border: "1px solid var(--border)",
          }}
        >
          <div style={{ width: `${pct}%`, height: "100%", background: "var(--accent)" }} />
        </div>

        {error && (
          <p className="muted" style={{ color: "var(--danger)", marginTop: 10 }}>
            {error}
          </p>
        )}

        <div style={{ display: "grid", gap: 10, marginTop: 16 }}>
          {steps.map((step) => (
            <div
              key={step.id}
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 14,
                flexWrap: "wrap",
                padding: "12px 14px",
                borderRadius: 10,
                border: "1px solid var(--border)",
                background: step.done ? "var(--bg-subtle)" : "transparent",
              }}
            >
              <div style={{ display: "flex", gap: 12, alignItems: "flex-start", flex: "1 1 320px" }}>
                {step.done ? (
                  <CheckCircle2 size={18} style={{ color: "var(--success, #10b981)", marginTop: 2, flexShrink: 0 }} />
                ) : (
                  <Circle size={18} className="muted" style={{ marginTop: 2, flexShrink: 0 }} />
                )}
                <div>
                  <div style={{ fontWeight: 600 }}>{step.title}</div>
                  <div className="muted" style={{ fontSize: 13, marginTop: 2 }}>
                    {step.detail}
                  </div>
                </div>
              </div>
              <Link to={step.ctaTo} className={step.done ? "btn btn-sm" : "btn btn-sm btn-primary"}>
                {step.ctaLabel}
              </Link>
            </div>
          ))}
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: 16 }}>
        <div className="card">
          <div className="row" style={{ gap: 8, alignItems: "center", marginBottom: 8 }}>
            <Terminal size={18} />
            <h2 style={{ margin: 0, fontSize: 16 }}>Local Agent Quickstart</h2>
          </div>
          <p className="muted" style={{ fontSize: 13 }}>
            Run the agent on developer or server hosts to inspect only explicitly approved local MCP configurations.
          </p>
          <CopyCommand label="1. Install agent package" command="python -m pip install -e ./mcpscan-agent" />
          <CopyCommand
            label="2. Enroll with short-lived token"
            command={`mcpscan-agent enroll --api-url ${origin} --token <ENROLL_TOKEN>`}
          />
          <CopyCommand label="3. Approve & sync inventory" command="mcpscan-agent approve && mcpscan-agent sync" />
        </div>

        <div className="card">
          <div className="row" style={{ gap: 8, alignItems: "center", marginBottom: 8 }}>
            <Shield size={18} />
            <h2 style={{ margin: 0, fontSize: 16 }}>Optional MCP Security Gateway</h2>
          </div>
          <p className="muted" style={{ fontSize: 13 }}>
            Deploy inside your own infrastructure to mediate <code>tools/list</code> and <code>tools/call</code> with{" "}
            <strong>ALLOW / WARN / BLOCK</strong> rules. Disabled by default on public SaaS (
            <code>enable_security_gateway=False</code>).
          </p>
          <CopyCommand label="1. Install gateway package" command="python -m pip install -e ./mcpscan-gateway" />
          <CopyCommand
            label="2. Start local gateway proxy"
            command="mcpscan-gateway serve --config gateway.json --port 8787"
          />
          <div className="row" style={{ marginTop: 12, gap: 8 }}>
            <Link to="/gateway" className="btn btn-sm">
              Gateway Console
            </Link>
            <Link to="/rules" className="btn btn-sm">
              Policy Rules
            </Link>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="row" style={{ gap: 8, alignItems: "center", marginBottom: 10 }}>
          <Lock size={18} />
          <h2 style={{ margin: 0, fontSize: 16 }}>Product Transparency &amp; Scope Boundaries</h2>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12 }}>
          <div style={{ padding: 10, border: "1px solid var(--border)", borderRadius: 8 }}>
            <div style={{ fontWeight: 600, fontSize: 13 }}>
              <ScanSearch size={14} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
              Static Findings vs. Runtime Behavior
            </div>
            <p className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              Static &amp; semantic analyzers inspect tool descriptions, schemas, and annotations. They do not execute
              untrusted code or prove runtime exploitability.
            </p>
          </div>
          <div style={{ padding: 10, border: "1px solid var(--border)", borderRadius: 8 }}>
            <div style={{ fontWeight: 600, fontSize: 13 }}>
              <Activity size={14} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
              Potential Attack Paths vs. Confirmed Exploits
            </div>
            <p className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              Attack graphs model inferred capability chains (e.g. sensitive read → egress) to guide review, not
              confirmed live breaches.
            </p>
          </div>
          <div style={{ padding: 10, border: "1px solid var(--border)", borderRadius: 8 }}>
            <div style={{ fontWeight: 600, fontSize: 13 }}>
              <Server size={14} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
              Live Monitoring vs. Stale State
            </div>
            <p className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              Servers without recent agent heartbeats or removed from client configs are marked stale/removed rather than
              silently hidden.
            </p>
          </div>
          <div style={{ padding: 10, border: "1px solid var(--border)", borderRadius: 8 }}>
            <div style={{ fontWeight: 600, fontSize: 13 }}>
              <KeyRound size={14} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
              Disabled Optional Controls
            </div>
            <p className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              Dynamic execution remains disabled by default (<code>enable_dynamic_worker_plane=False</code>); CI/CD keys
              are scoped strictly to your organization.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
