# MCPScan Security Gateway — Threat Model & Protocol Architecture (`docs/GATEWAY_ARCHITECTURE.md`)

> [!IMPORTANT]
> **Deployment Boundary:** `mcpscan-gateway` is an **optional, separately deployable** component that runs inside the **customer's own infrastructure** (workstation, VPC, or Kubernetes cluster). It never accepts arbitrary shell commands from the public SaaS API and never replaces the static scanner or local `mcpscan-agent`.

---

## 1. System & Protocol Architecture

```text
+-----------------------+        MCP (Streamable HTTP / stdio)        +-----------------------------+
|  AI Host / MCP Client | <=========================================> |   mcpscan-gateway (Proxy)   |
| (Claude/Cursor/Agent) |   initialize, tools/list, tools/call, notif |  - Session & Protocol Neg.  |
+-----------------------+                                             |  - Policy Engine (A/W/B)    |
                                                                      |  - Tool Fingerprint Guard   |
                                                                      |  - Backpressure & Timeouts  |
                                                                      |  - Redacted Audit Buffer    |
                                                                      +--------------+--------------+
                                                                                     |
                                         +-------------------------------------------+-------------------------------------------+
                                         |                                                                                       |
                                         v (Only explicitly configured & authorized upstreams)                                   v (HTTPS + X-Gateway-Credential)
                        +-------------------------------------+                                                 +-------------------------------------+
                        |   Upstream MCP Server(s)            |                                                 |        MCPScan SaaS Control Plane   |
                        | - Local stdio (minimal env, JobObj) |                                                 | - /api/v1/gateways/heartbeat        |
                        | - Streamable HTTP (SSRF-guarded)    |                                                 | - /api/v1/gateways/policies         |
                        | - Legacy SSE (explicitly opted-in)  |                                                 | - /api/v1/gateways/audit            |
                        +-------------------------------------+                                                 +-------------------------------------+
```

### Protocol Mediation Flow
1. **Session Establishment (`initialize` & `notifications/initialized`):**
   - Client sends `initialize` (`protocolVersion`, `capabilities`, `clientInfo`).
   - Gateway negotiates protocol version with the authorized upstream (supporting `2025-03-26`, `2024-11-05`, and compatible MCP revisions) and issues/maps a gateway session ID (`Mcp-Session-Id` on Streamable HTTP).
2. **Tool Discovery (`tools/list` + Pagination):**
   - Gateway forwards `tools/list` (preserving `cursor` / `nextCursor` pagination) to the upstream.
   - For every returned tool, the gateway computes its canonical **v2 tool-definition fingerprint** and evaluates discovery-time policies:
     - **Definition Drift:** Compares live v2 fingerprint against the approved `approved_fingerprint` (if configured). Unapproved mutations are flagged or blocked before returning/invoking.
     - **Discovery Filtering:** Optionally Annotates or blocks `BLOCK`-listed tools from being exposed or invoked.
3. **Tool Invocation (`tools/call`):**
   - **Pre-Forward Policy Evaluation:** Before any bytes reach the upstream server, the gateway evaluates:
     1. Approved tool allowlists / explicit exceptions.
     2. Tool / Server / Organization `BLOCK` / `WARN` / `ALLOW` rules.
     3. Risk score thresholds and dangerous/sensitive capability restrictions (`EXECUTE`, `READ_SENSITIVE`, `EGRESS`).
     4. Approved v2 tool-definition fingerprint match (prevents rug-pull / tool-poisoning drift between discovery and invocation).
   - **`BLOCK`:** Immediately returns a JSON-RPC error (`-32003 Policy blocked`) to the MCP client. **Zero invocation bytes reach the upstream server.**
   - **`WARN`:** Records a warning audit event + header/telemetry, then forwards `tools/call` to the upstream.
   - **`ALLOW`:** Records an allow audit event and forwards `tools/call` to the upstream.
4. **Notifications, Errors & Reconnection:**
   - JSON-RPC notifications (no `id`) are forwarded cleanly (`202 Accepted` on Streamable HTTP) or handled locally.
   - Upstream disconnects/EOF trigger bounded reconnection with session re-initialization where configured; upstream timeouts (`request_timeout_seconds`) return deterministic JSON-RPC timeout errors (`-32001`).

---

## 2. Threat Model & Mitigations

| Threat ID | Threat / Attack Vector | Trust Boundary | Mitigation in `mcpscan-gateway` |
|---|---|---|---|
| **GW-T1** | **Rug-Pull / Tool-Definition Drift** (upstream mutates tool description or schema after approval) | Gateway <-> Upstream | `tools/list` computes canonical `v2` SHA-256 fingerprint; `tools/call` refuses invocation (`BLOCK`) if live fingerprint diverges from `approved_fingerprint` (unless explicitly exempted). Note: matching descriptions/fingerprints do **not** prove runtime implementation safety; static/dynamic vetting remains required. |
| **GW-T2** | **Unauthorized Tool Execution / Capability Abuse** | Client -> Gateway -> Upstream | Pre-invocation policy engine evaluates tool allowlists, capability restrictions (`EXECUTE`, `EGRESS`, `READ_SENSITIVE`), and risk thresholds before forwarding `tools/call`. |
| **GW-T3** | **Public SaaS RCE / Command Injection** | Public SaaS -> Gateway | SaaS API **never** pushes shell `command`/`args`/`env` to gateways. Upstream targets are strictly configured locally in customer-owned gateway config. |
| **GW-T4** | **SSRF & Redirect Abuse on HTTP/SSE Upstreams** | Gateway -> Upstream HTTP | Reuses `validate_and_resolve_url` / SSRF guard (blocks private/loopback/link-local/CGNAT IPs by default unless explicitly permitted for local customer upstreams; disables HTTP redirects). |
| **GW-T5** | **Sensitive Argument / Credential Leakage in Audit Logs** | Gateway -> Audit Store / SaaS | Audit records capture `request_id`, `server`, `tool`, `decision`, `reason`, `timestamp`, `org_id`, `gateway_id`, and **redact** raw arguments/credentials by default (recording only redacted keys/hashes when `log_redacted_arg_keys=true`). |
| **GW-T6** | **Control-Plane Outage / Policy Fetch Failure** | Gateway <-> SaaS | **Fail-Closed by default** (`failure_mode="fail_closed"`) for high-risk/unverified calls. `fail_open` requires explicit administrator configuration (`failure_mode="fail_open"`). Last-known-good policies are cached locally across restarts; unsent audit events are buffered locally and flushed on reconnect. |
| **GW-T7** | **Resource Exhaustion / Slowloris / Flood** | Client -> Gateway -> Upstream | Configurable `max_concurrent_requests` semaphore (returns `-32008` backpressure error when saturated), bounded payload size, and strict `upstream_timeout_seconds`. |
| **GW-T8** | **Cross-Tenant Spoofing / Replay** | Gateway <-> SaaS | Gateway authenticates via rotating `X-Gateway-Credential` (SHA-256 hashed in DB, org-scoped); all SaaS policy/audit/health endpoints enforce `org_id` isolation (`404` across tenants). |

---

## 3. Conservative Defaults & Failure Modes
- **Default Policy Posture:** High-risk capabilities (`EXECUTE`, `EGRESS` combined with `READ_SENSITIVE`) and unapproved definition drift default to `BLOCK` in strict mode, and `failure_mode` defaults to **`fail_closed`**.
- **Explicit Fail-Open Opt-In:** Administrators may configure `failure_mode="fail_open"` per gateway only where availability outweighs strict enforcement; every fail-open bypass is recorded in audit logs with reason `fail_open_bypass`.
- **Live Telemetry Honesty:** The SaaS dashboard displays gateway status as `online` **only** when authenticated `POST /api/v1/gateways/heartbeat` telemetry was received within the active heartbeat window (5 minutes).
