import React, { useState } from "react";
import { Check, Copy, Cpu, RefreshCw } from "lucide-react";
import { Link } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { StatusBadge } from "../components/ui/Badges";
import { useToast } from "../components/ui/ToastContext";

export function AgentEnrollmentPage() {
  const { pushToast } = useToast();
  const [name, setName] = useState("workstation-agent");
  const [ttlMinutes, setTtlMinutes] = useState(15);
  const [osTab, setOsTab] = useState<"windows" | "macos" | "linux">("windows");
  const [tokenInfo, setTokenInfo] = useState<{
    agent_id: string;
    enrollment_token: string;
    expires_at: string;
  } | null>(null);
  const [verifiedStatus, setVerifiedStatus] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiRequest<{
        agent_id: string;
        enrollment_token: string;
        expires_at: string;
      }>("/api/v1/agents/enrollment-tokens", {
        method: "POST",
        body: JSON.stringify({ name, ttl_minutes: ttlMinutes }),
      });
      setTokenInfo(res);
      setVerifiedStatus("pending");
      pushToast("One-time enrollment token generated.", "success");
    } catch (err) {
      setError(
        err instanceof ApiError ? err.detail : "Failed to create enrollment token (Admin role required)."
      );
    } finally {
      setBusy(false);
    }
  };

  const checkHeartbeat = async () => {
    if (!tokenInfo) return;
    try {
      const res = await apiRequest<{ items: Array<{ agent_id: string; status: string }> }>("/api/v1/agents");
      const match = res.items.find((a) => a.agent_id === tokenInfo.agent_id);
      if (match) {
        setVerifiedStatus(match.status);
        pushToast(`Agent status: ${match.status}`, match.status === "connected" ? "success" : "info");
      }
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to check agent status.", "error");
    }
  };

  const apiOrigin = window.location.origin;
  const tokStr = tokenInfo ? tokenInfo.enrollment_token : "<ENROLLMENT_TOKEN>";

  const cmdMap: Record<"windows" | "macos" | "linux", string> = {
    windows: `# 1. Install least-privilege agent (no Admin required)
cd mcpscan-agent
python -m pip install -e .

# 2. Discover local MCP client configs (Claude Desktop, Cursor, VS Code, Windsurf)
mcpscan-agent discover

# 3. Explicitly review and approve a server
mcpscan-agent approve --server <SERVER_NAME>

# 4. Enroll using the one-time token (stored in Windows DPAPI)
mcpscan-agent enroll --api-url ${apiOrigin} --token ${tokStr} --name ${name}

# 5. Verify heartbeat and sync sanitized tool metadata
mcpscan-agent heartbeat
mcpscan-agent sync --scan`,
    macos: `# 1. Install least-privilege agent
cd mcpscan-agent && python3 -m pip install -e .

# 2. Discover local configs & approve server
mcpscan-agent discover
mcpscan-agent approve --server <SERVER_NAME>

# 3. Enroll (stored in macOS Keychain)
mcpscan-agent enroll --api-url ${apiOrigin} --token ${tokStr} --name ${name}

# 4. Verify heartbeat & sync
mcpscan-agent heartbeat && mcpscan-agent sync --scan`,
    linux: `# 1. Install least-privilege agent
cd mcpscan-agent && python3 -m pip install -e .

# 2. Discover local configs & approve server
mcpscan-agent discover
mcpscan-agent approve --server <SERVER_NAME>

# 3. Enroll (stored in Linux Secret Service / restricted 0600)
mcpscan-agent enroll --api-url ${apiOrigin} --token ${tokStr} --name ${name}

# 4. Verify heartbeat & sync
mcpscan-agent heartbeat && mcpscan-agent sync --scan`,
  };

  const copyCommands = async () => {
    try {
      await navigator.clipboard.writeText(cmdMap[osTab]);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  return (
    <div style={{ maxWidth: 860, margin: "0 auto" }}>
      <div className="page-header">
        <div>
          <h1 className="page-title">Agent Enrollment Wizard</h1>
          <p className="page-desc">
            Connect a least-privilege local agent using short-lived tokens and OS-backed credential storage.
          </p>
        </div>
        <Link to="/inventory/agents" className="btn">
          <Cpu size={14} /> Connected Agents
        </Link>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      <div className="card" style={{ marginBottom: 16 }}>
        <h2 className="card-title">Step 1 — Generate Short-Lived Enrollment Token</h2>
        <p className="muted" style={{ fontSize: 13 }}>
          Tokens are single-use, expire automatically, and are exchanged for a rotating agent credential.
        </p>
        <form onSubmit={handleGenerate}>
          <div className="row">
            <div className="field" style={{ flex: 2, minWidth: 220 }}>
              <label htmlFor="agent-name">Agent Name</label>
              <input id="agent-name" required value={name} onChange={(e) => setName(e.target.value)} />
            </div>
            <div className="field" style={{ flex: 1, minWidth: 140 }}>
              <label htmlFor="agent-ttl">Token TTL (minutes)</label>
              <input
                id="agent-ttl"
                type="number"
                min={1}
                max={60}
                value={ttlMinutes}
                onChange={(e) => setTtlMinutes(Number(e.target.value))}
              />
            </div>
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Generating..." : "Generate Short-Lived Enrollment Token"}
          </button>
        </form>

        {tokenInfo && (
          <div className="alert alert-info" style={{ marginTop: 14, marginBottom: 0 }}>
            <strong>
              Enrollment Token (shown once, expires {new Date(tokenInfo.expires_at).toLocaleString()}):
            </strong>
            <pre className="mono" style={{ marginTop: 8, overflowX: "auto" }}>
              {tokenInfo.enrollment_token}
            </pre>
          </div>
        )}
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", marginBottom: 10 }}>
          <h2 className="card-title" style={{ margin: 0 }}>
            Step 2 — Install, Enroll &amp; Verify
          </h2>
          <div className="row">
            {(["windows", "macos", "linux"] as const).map((osKey) => (
              <button
                key={osKey}
                type="button"
                className={`btn btn-sm ${osTab === osKey ? "btn-primary" : ""}`}
                onClick={() => setOsTab(osKey)}
              >
                {osKey === "windows" ? "Windows" : osKey === "macos" ? "macOS" : "Linux"}
              </button>
            ))}
            <button type="button" className="btn btn-sm" onClick={copyCommands}>
              {copied ? <Check size={13} /> : <Copy size={13} />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
        </div>
        <pre className="mono" style={{ overflowX: "auto", fontSize: 12.5, background: "var(--surface-elevated)", padding: 14, borderRadius: 10 }}>
          {cmdMap[osTab]}
        </pre>
      </div>

      {tokenInfo && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <div>
              <h2 className="card-title" style={{ margin: 0 }}>Step 3 — Verify Connectivity</h2>
              <p className="muted" style={{ margin: "4px 0 0", fontSize: 13 }}>
                Current status: <StatusBadge status={verifiedStatus || "pending"} />
              </p>
            </div>
            <button type="button" className="btn" onClick={() => void checkHeartbeat()}>
              <RefreshCw size={14} /> Check Heartbeat
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
