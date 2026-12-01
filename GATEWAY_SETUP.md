# MCPScan Security Gateway Setup (`GATEWAY_SETUP.md`)

The **MCPScan Security Gateway** (`mcpscan-gateway`) is an optional, customer-hosted proxy that sits between your AI agent/MCP client and your authorized upstream MCP servers. It mediates `initialize`, `tools/list`, and `tools/call` and enforces **ALLOW**, **WARN**, and **BLOCK** policies before a request ever reaches an upstream server.

> **Important:** The gateway runs in **your own infrastructure** and is disabled by default on the public SaaS (`MCPSCAN_ENABLE_SECURITY_GATEWAY=false`).

---

## 1. Install the Gateway

**Windows (PowerShell):**
```powershell
python -m pip install -e .\mcpscan-gateway
```

**Linux / macOS:**
```bash
python3 -m pip install -e ./mcpscan-gateway
```

---

## 2. Create a Gateway Configuration (`gateway.json`)

```json
{
  "upstreams": [
    {
      "name": "internal-tools",
      "transport": "http",
      "url": "http://127.0.0.1:9000/mcp",
      "allow_private_network": true,
      "timeout_seconds": 10.0
    }
  ],
  "failure_mode": "fail_closed",
  "rules": [
    {
      "name": "block-shell-execution",
      "action": "BLOCK",
      "capability": "EXECUTE",
      "priority": 10,
      "reason": "Shell execution tools are blocked by policy."
    },
    {
      "name": "warn-egress",
      "action": "WARN",
      "capability": "EGRESS",
      "priority": 50,
      "reason": "External egress tool call audited."
    }
  ]
}
```

---

## 3. Start the Gateway Proxy

```bash
mcpscan-gateway serve --config gateway.json --host 127.0.0.1 --port 8787
```

Point your MCP client to `http://127.0.0.1:8787/mcp` (or `/mcp/internal-tools`).

---

## 4. Security Guarantees
- **Pre-Invocation Blocking:** `BLOCK` decisions return JSON-RPC error `-32003` **before** forwarding to the upstream server.
- **Cache-Miss Protection:** If a client sends `tools/call` without calling `tools/list` first, the gateway lazily fetches `tools/list` and fails closed (`missing_tool_metadata`) if metadata is unavailable.
- **Argument Redaction:** Audit events record only argument key names (with sensitive keys marked `[SENSITIVE_REDACTED]`), never raw secret values.
- **Drift Protection:** Pin `approved_fingerprints` (v2 SHA-256) to block rug-pull tool definition mutations mid-session.
