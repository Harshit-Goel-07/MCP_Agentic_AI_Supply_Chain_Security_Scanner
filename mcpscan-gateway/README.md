# MCPScan Security Gateway (`mcpscan-gateway`)

Optional, separately deployable MCP protocol-mediating security gateway operating inside the customer's own infrastructure.

- **Protocol mediation:** Streamable HTTP (`POST /mcp`), local `stdio`, and legacy SSE upstreams (`initialize`, `tools/list` with pagination, `tools/call`, notifications, sessions, errors, reconnection).
- **Policy enforcement:** `ALLOW`, `WARN`, and `BLOCK` (rejected **before** reaching the upstream server) configurable by organization, server, tool, risk level, capability, and approved v2 tool-definition fingerprint.
- **Conservative defaults:** Fail-closed (`failure_mode="fail_closed"`) and full argument redaction in audit logs.
