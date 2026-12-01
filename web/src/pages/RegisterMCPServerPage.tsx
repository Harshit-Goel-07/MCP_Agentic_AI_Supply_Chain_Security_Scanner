import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";

const SAMPLE_TOOLS_JSON = JSON.stringify(
  [
    {
      name: "read_workspace_file",
      description: "Read a file from the local workspace directory.",
      input_schema: {
        type: "object",
        properties: { path: { type: "string" } },
        required: ["path"],
      },
    },
  ],
  null,
  2
);

export function RegisterMCPServerPage() {
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [client, setClient] = useState("manual");
  const [transport, setTransport] = useState("http");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [toolsText, setToolsText] = useState(SAMPLE_TOOLS_JSON);
  const [triggerScan, setTriggerScan] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    let parsedTools: unknown[];
    try {
      const parsed = JSON.parse(toolsText);
      if (!Array.isArray(parsed)) {
        setError("Tools JSON must be an array of tool objects.");
        return;
      }
      parsedTools = parsed;
    } catch {
      setError("Invalid JSON in tools definition.");
      return;
    }

    setBusy(true);
    try {
      const res = await apiRequest<{ server_id: string }>("/api/v1/inventory/servers", {
        method: "POST",
        body: JSON.stringify({
          name,
          client,
          transport,
          endpoint_url: endpointUrl.trim() || null,
          tools: parsedTools,
          trigger_scan: triggerScan,
        }),
      });
      navigate(`/inventory/servers/${res.server_id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to register MCP server.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card" style={{ maxWidth: 720, margin: "0 auto" }}>
      <h1>Register MCP Server</h1>
      <p className="muted">
        Register server metadata and tool definitions for versioned inventory and static security
        assessment. Never submit OS commands, arguments, or credentials.
      </p>
      {error && <div role="alert" className="alert alert-error">{error}</div>}
      <form onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="srv-name">Server Name</label>
          <input id="srv-name" required value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. notes-mcp" />
        </div>
        <div className="row">
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="srv-client">Client / Source</label>
            <select id="srv-client" value={client} onChange={(e) => setClient(e.target.value)}>
              <option value="manual">Manual</option>
              <option value="claude-desktop">Claude Desktop</option>
              <option value="cursor">Cursor</option>
              <option value="vscode">VS Code</option>
              <option value="windsurf">Windsurf</option>
            </select>
          </div>
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="srv-transport">Transport</label>
            <select id="srv-transport" value={transport} onChange={(e) => setTransport(e.target.value)}>
              <option value="http">Streamable HTTP</option>
              <option value="sse">Legacy SSE</option>
              <option value="stdio">Local stdio (via Agent)</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>
        </div>
        <div className="field">
          <label htmlFor="srv-url">Endpoint URL (optional, no credentials)</label>
          <input id="srv-url" value={endpointUrl} onChange={(e) => setEndpointUrl(e.target.value)} placeholder="https://mcp.example.com/mcp" />
        </div>
        <div className="field">
          <label htmlFor="srv-tools">Tool Definitions (JSON array)</label>
          <textarea
            id="srv-tools"
            rows={10}
            value={toolsText}
            onChange={(e) => setToolsText(e.target.value)}
            style={{ fontFamily: "monospace" }}
          />
        </div>
        <div className="field">
          <label className="row" style={{ gap: 8 }}>
            <input type="checkbox" checked={triggerScan} onChange={(e) => setTriggerScan(e.target.checked)} style={{ width: "auto" }} />
            <span>Run security assessment immediately after registration</span>
          </label>
        </div>
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? "Registering..." : "Register Server"}
        </button>
      </form>
    </div>
  );
}
