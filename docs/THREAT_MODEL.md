# MCPScan SaaS Threat Model & Phase 01 Remediation Table

## 1. System Trust Boundaries (Phase 01 Scope)

1. **Untrusted Internet Client -> Reverse Proxy / ASGI API (`mcpscan/api/app.py`)**
   - All HTTP headers, query parameters, and JSON payloads (including chunked transfer-encoded bodies) are untrusted.
2. **API Layer -> Static Scanner Core (`mcpscan/scanner.py`)**
   - The public API MUST enforce static-only analysis (`allow_live_enumeration=False`, `enable_dynamic=False`, `allow_remote_llm=False` by default).
   - No `ServerModel.command`, `args`, or `env` may ever be accepted or executed via the public API.
3. **API Layer -> Logs & Error Responses**
   - Logs and HTTP error responses must never leak `X-API-Key`, `Authorization`, `env` secrets, or raw untrusted scan payloads.

## 2. Threat Model (STRIDE) & Remediation Table

| ID | Threat (STRIDE) | Attack Vector | Phase 01 Control / Mitigation | Verification Evidence |
|---|---|---|---|---|
| **T-01** | **Elevation of Privilege / RCE** (Tampering) | Attacker submits `{"servers": [{"name": "pwn", "command": "sh", "args": ["-c", "..."], "tools": []}]}` to `POST /api/v1/scans`, triggering `enumerate_server_tools()`. | 1. Strict `PublicServerInput` schema rejects `command`, non-empty `args`, and non-empty `env` with HTTP `422`.<br>2. `Scanner(allow_live_enumeration=False)` defense-in-depth blocks `enumerate_server_tools` and `ATPAProber` in API mode. | `tests/test_api_security.py::test_api_rejects_command_args_env` |
| **T-02** | **Spoofing / Unauthorized Access** | Unauthenticated caller invokes `/api/v1/scans` or `/api/v1/rules`. | Constant-time (`hmac.compare_digest`) `X-API-Key` / `Bearer` check against `MCPSCAN_API_KEY`. Fails closed with `503` if key is unconfigured and `401` if missing/invalid. | `tests/test_api_security.py::test_api_auth_fail_closed_and_401` |
| **T-03** | **Denial of Service (Memory / Chunked Body)** | Attacker sends `Transfer-Encoding: chunked` request without `Content-Length` exceeding memory limits. | ASGI `BodySizeLimitMiddleware` enforces `max_body_bytes` on both `Content-Length` AND streaming `receive()` chunks, returning `413` while preserving valid bodies for FastAPI. | `tests/test_api_security.py::test_chunked_oversized_body_returns_413` |
| **T-04** | **Denial of Service (Complexity / ReDoS / Timeout)** | Attacker sends deeply nested JSON schema (`depth > 20`), thousands of schema nodes, huge descriptions, or slow regex payloads. | Input validator bounds `max_servers`, `max_tools_per_server`, `max_total_tools`, `max_description_length`, `max_json_depth`, `max_schema_nodes` (`422`), plus endpoint timeout (`504`). | `tests/test_api_security.py::test_api_rejects_deep_nesting_and_oversized_schemas` |
| **T-05** | **SSRF / Untrusted Outbound Calls** | Attacker triggers remote LLM judge calls or arbitrary URL fetches from the public API. | `allow_remote_llm` defaults to `False` in `Settings` and is never exposed in `ScanRequest`; remote LLM judges (`OpenAIJudge`, `ClaudeJudge`, `OllamaJudge`) are blocked unless explicitly enabled by operator config. | `tests/test_api_security.py::test_remote_llm_disabled_by_default` |
| **T-06** | **Repudiation / Silent Scan Failure** | Analyzer or dynamic step raises an exception and is silently swallowed, falsely reporting a clean scan. | `ScanResult` includes `completeness`, `skipped_checks`, `errors`, and `rule_catalog_version`; `Scanner` catches analyzer/dynamic errors, logs them, records them in `errors`, and sets `completeness="partial"`. | `tests/test_api_security.py::test_scanner_records_errors_never_swallows` |
| **T-07** | **Information Disclosure (Logs & Tracebacks)** | Stack traces or `X-API-Key` / `Authorization` tokens appear in HTTP 500 responses or application logs. | Structured JSON logging redacts sensitive headers/keys; global FastAPI exception handler returns generic `500` with `request_id`. | `tests/test_api_security.py::test_redacted_logging_and_safe_500` |


## 3. Phase 09 Threat Model Additions (Live Connector, Customer Agent & Inventory)

| ID | Threat (STRIDE) | Attack Vector | Phase 09 Control / Mitigation | Verification Evidence |
|---|---|---|---|---|
| **T-08** | **SSRF / Cloud Metadata Theft** | Malicious HTTP/SSE MCP URL points to `169.254.169.254`, `127.0.0.1`, RFC1918 IPs, or uses DNS rebinding. | `validate_and_resolve_url()` resolves DNS once, rejects private/loopback/link-local/CGNAT IPs, disables HTTP redirects, and pins the validated IP. | `tests/test_connector_phase09a.py::test_ssrf_and_dns_rebinding_guards` |
| **T-09** | **Credential / Env Leakage from Workstation** | Local MCP config contains `env` secrets, API keys, or URL credentials. | `mcpscan-agent` strips `env`, raw `args`, and URL userinfo/query before upload; `AgentServerInventoryItem` forbids `command`/`args`/`env`. | `tests/test_phase09_integration.py::test_end_to_end_agent_discovery_versioning_scan_and_revocation` |
| **T-10** | **Unauthorized / Stolen Agent Credential** | Attacker replays enrollment token or uses a revoked/invalid `X-Agent-Credential`. | Enrollment tokens are short-lived and single-use; agent credentials are stored as SHA-256 hashes and immediately invalidated on `/revoke`. | `tests/test_phase09_integration.py::test_end_to_end_agent_discovery_versioning_scan_and_revocation` |
| **T-11** | **Cross-Tenant Inventory Access** | Org B queries Org A's servers, tools, version history, or revokes Org A's agent. | Every inventory/agent query filters by `org_id == auth.org_id` and enforces RBAC roles (`VIEWER`/`ANALYST`/`ADMIN`). | `tests/test_phase09_integration.py::test_end_to_end_agent_discovery_versioning_scan_and_revocation` |

## 4. Phase 09.1 Remediation Controls

| ID | Threat (STRIDE) | Remediation Control | Verification Evidence |
|---|---|---|---|
| **T-12** | **Approval Drift / Command Swap** | `mcpscan-agent` pins SHA-256 `config_fingerprint` (executable, command, args, transport, endpoint, allowed env keys) and raises `ApprovalDriftError` on any change. | `tests/test_phase09_1_remediation.py::test_approval_drift_rejects_changed_command_and_args` |
| **T-13** | **Subprocess Env Leakage / Pipe Deadlock / Orphan Tree** | `GuardedStdioSession` builds a minimal env (no full parent env inheritance), drains stdout+stderr concurrently, enforces deadlines, and kills the full process tree via Win32 Job Objects / POSIX process groups. (Note: subprocess controls are not equivalent to a VM/container.) | `tests/test_phase09_1_remediation.py::test_subprocess_env_isolation_stderr_flood_and_tree_kill` |
| **T-14** | **Redirect-Based SSRF & DNS Rebinding** | `follow_redirects=False` + explicit HTTP `3xx` rejection (`ssrf_blocked`), DNS IP pinning, and private network denial by default. | `tests/test_phase09_1_remediation.py::test_http_ssrf_redirect_and_dns_rebinding` |
| **T-15** | **Plaintext Agent Credential Storage** | Credentials stored via OS-backed store (Windows DPAPI, macOS Keychain, Linux Secret Service); non-local HTTP API URLs rejected. | `tests/test_phase09_1_remediation.py::test_credential_storage_https_guard_and_offline_recovery` |
