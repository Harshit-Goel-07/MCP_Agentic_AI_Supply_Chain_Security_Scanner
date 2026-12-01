# MCPScan User Guide

This guide explains how each part of MCPScan works in plain language.

---

## 1. How MCPScan Works (In Simple Terms)
1. **Static Scanner (`mcpscan`):** Reads MCP tool names, descriptions, input/output schemas, and annotations. It flags prompt injection, hidden Unicode smuggling, secret-exfiltration instructions, and dangerous capability combinations (`READ_SENSITIVE` -> `EGRESS`) without executing untrusted code.
2. **SaaS Control Plane (Web UI + FastAPI):** Stores your organization's scans, servers, tool versions, security alerts, policies, and audit logs. Each organization is strictly isolated (`404` across tenants).
3. **Local Agent (`mcpscan-agent`):** Runs on developer or server machines. You explicitly approve which local MCP servers it may inspect; it reads tool definitions via MCP `tools/list` and reports sanitized metadata + v2 fingerprints to the SaaS.
4. **Notification Worker (`mcpscan.notifications`):** Delivers alerts via Email, Slack, or HMAC-signed webhooks with retries and a dead-letter queue (`DLQ`).
5. **Optional Security Gateway (`mcpscan-gateway`):** Runs inside your own network as a proxy between an AI client and your MCP servers, enforcing `ALLOW`, `WARN`, and `BLOCK` policies before a tool call reaches the upstream server.

---

## 2. Customer Workflows

### A. Onboarding & First Scan
1. Sign up on `/signup` with your work email and organization name.
2. Verify your email, then review the **Getting Started** page (`/onboarding`) showing live setup progress.
3. Go to **New Security Scan** (`/scans/new`), paste a manifest JSON (or load a sample fixture), and click **Run Static Scan**.
4. Inspect findings, OWASP MCP Top 10 mappings, evidence, and download **SARIF 2.1.0** or **HTML** reports.

### B. Server & Tool Inventory
- **Register Authorized Servers** (`/inventory/servers/new`) via Streamable HTTP/SSE URL or pasted tool definitions. Public API endpoints never execute arbitrary local shell commands.
- **Tool Version History** (`/inventory/tools`): Every tool definition gets a canonical SHA-256 `fingerprint_v2`. Any description, schema, or annotation change increments the version and raises an alert.

### C. Alerts & Incident Investigation
- Open **Alerts & Incidents** (`/alerts`) to search/filter alerts, inspect timeline history, and **Acknowledge**, **Resolve**, or **Suppress** alerts.
- Open **Notification Integrations** on `/alerts` to enable org notifications and add Email, Slack, or HMAC-signed Webhook channels.

### D. Account Data, Retention & Deletion
- Organization admins can configure retention days and trigger retention purges in **Team & Organization** (`/settings/org`).
- Users can export their account data (`GET /api/v1/auth/me/export`) and review Privacy Policy & Terms of Service at `/legal`.
