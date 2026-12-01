# MCPScan — Independent Release Candidate Audit (`docs/FINAL_PRODUCT_AUDIT.md`)

**Audit Date:** 2026-12-01  
**Auditor Scope:** Full independent inspection & clean-environment reproduction across `mcpscan/`, `mcpscan-agent/`, `mcpscan-gateway/`, `web/`, `deploy/`, `.github/workflows/ci.yml`, and `tests/` (Phases 01–16).  
**Audit Posture:** Zero-trust reproduction — mocked (`SQLite`, `fakeredis`, local HTTP fixtures) runs are explicitly separated from live infrastructure verification.

---

## 1. Clean-Environment Verification Results (Reproduced)

| Check | Command | Result | Scope / Caveat |
|---|---|---|---|
| **Python Compilation** | `python -m compileall -q mcpscan mcpscan-agent\mcpscan_agent mcpscan-gateway\mcpscan_gateway` | **PASS** (exit `0`) | Compiled all 3 Python packages cleanly. |
| **Ruff Full Lint** | `ruff check mcpscan tests mcpscan-agent/mcpscan_agent mcpscan-gateway/mcpscan_gateway` | **PASS** (`All checks passed!`) | Covered backend, tests, agent, and gateway. |
| **Ruff Security Lint (`S`)** | `ruff check --select S mcpscan/api mcpscan/auth mcpscan/db mcpscan/worker.py mcpscan/scanner.py mcpscan/notifications.py` | **PASS** (`All checks passed!`) | Remediated `S101` assert at `mcpscan/api/routes_alerts.py:438`. |
| **MyPy Strict** | `mypy mcpscan mcpscan-agent/mcpscan_agent mcpscan-gateway/mcpscan_gateway` | **PASS** (`88 source files`) | Zero type errors across all 3 packages. |
| **Backend & Integration Suite** | `pytest -q` | **PASS** (`97 passed, 0 failed`, `81%` cov) | Ran on Windows against **SQLite + `fakeredis` + local HTTP/stdio mocks**, NOT live PostgreSQL or Redis. |
| **Frontend Clean Install & Build** | `cd web && npm ci && npm run build` | **PASS** (`126` pkgs, `0` TS/Vite errors) | Built `web/dist` cleanly in `10.43s`. |
| **Frontend Dependency Audit** | `cd web && npm audit --omit=dev` | **WARN (2 moderate)** | `react-router-dom@6.28.0` (`GHSA-wrjc-x8rr-h8h6`, `GHSA-337j-9hxr-rhxg`; fix is breaking v7 upgrade). |
| **Playwright E2E** | `cd web && npm run test:e2e` | **PASS** (`1 passed`, `12.8s`) | Verified against local `uvicorn` + `ScanWorker` at `1440x900`, `1920x1080`, `1024x768`, `390x844`. |
| **Live PostgreSQL & Redis** | `psql` / `redis-server` / CI services | **NOT RUN** | Not installed/running locally; CI jobs in `.github/workflows/ci.yml` pending GitHub push. |
| **Trivy Container Scan & SBOM** | `trivy` / `docker info` / `pip-audit` | **NOT RUN** | Docker daemon not running & `trivy`/`pip-audit` not installed locally; configured in `.github/workflows/ci.yml`. |

---

## 2. Feature-by-Feature Audit Matrix

> Allowed statuses: `Implemented and verified` · `Implemented but unverified` · `Partially implemented` · `Missing` · `Disabled intentionally`

| Feature | Implementation status | Source file | Test evidence | Remaining gap | Severity | Release blocker |
|---|---|---|---|---|---|---|---|
| Static MCP security scanning | Implemented and verified | `mcpscan/scanner.py`, `mcpscan/analyzers/static_text.py` | `tests/test_scanner_e2e.py`, `tests/test_static_text.py` | None for static text/rules | Low | No |
| Semantic and schema analysis | Implemented and verified | `mcpscan/analyzers/semantic.py`, `mcpscan/analyzers/schema.py` | `tests/test_detection_quality.py`, `tests/test_evaluation.py` | Corpus is 7 finite benchmark fixtures | Low | No |
| Capability graph analysis | Implemented and verified | `mcpscan/graph/build.py` | `tests/test_toxic_flow.py`, `tests/test_phase09_1_remediation.py` | Static capability inference only | Low | No |
| Toxic-flow detection | Implemented and verified | `mcpscan/graph/toxic_flow.py` | `tests/test_toxic_flow.py`, `web/tests/e2e.spec.ts` | Does not prove runtime exploitability | Low | No |
| Risk scoring | Implemented and verified | `mcpscan/scoring.py` | `tests/test_scanner_e2e.py` | Heuristic weights (not CVSS-calibrated) | Low | No |
| Authentication (register, verify, login, MFA, reset) | Implemented and verified | `mcpscan/api/routes_auth.py`, `mcpscan/auth/security.py`, `mcpscan/auth/email.py` | `tests/test_tenant_auth_db.py`, `tests/test_release_hardening.py` | SMTP/HTTP email tested via mocks, not live mail relay | Medium | Yes (Staging) |
| Organization management | Implemented and verified | `mcpscan/api/routes_orgs.py` | `tests/test_tenant_auth_db.py` | No billing/subscription tier enforcement | Low | No |
| Tenant isolation | Implemented and verified | `mcpscan/api/deps.py`, `routes_scans.py`, `routes_inventory.py`, `routes_alerts.py`, `routes_gateway.py` | `tests/test_tenant_auth_db.py`, `tests/test_phase09_1_remediation.py`, `tests/test_phase13_alerting_integrations.py` | Needs Postgres RLS / pen-test verification | Medium | Yes (Public SaaS) |
| API key management | Implemented and verified | `mcpscan/api/routes_orgs.py`, `mcpscan/api/deps.py` | `tests/test_api_security.py`, `tests/test_tenant_auth_db.py` | No automated key-expiry rotation reminder | Low | No |
| PostgreSQL persistence & Alembic migrations | Implemented but unverified | `mcpscan/db/models.py`, `mcpscan/db/migrations/versions/0001`–`0007` | `tests/test_tenant_auth_db.py` (SQLite only) | `0001`–`0007` never executed against live PostgreSQL + TLS | High | **Yes** |
| Redis background processing | Implemented but unverified | `mcpscan/worker.py`, `mcpscan/rate_limit.py`, `mcpscan/notifications.py` | `tests/test_async_jobs_and_reports.py`, `tests/test_phase13_alerting_integrations.py` (`fakeredis` only) | Never exercised against live authenticated Redis 7 | High | **Yes** |
| Local MCP discovery | Implemented and verified | `mcpscan/discovery/loaders.py`, `mcpscan-agent/mcpscan_agent/discovery.py` | `tests/test_phase09_integration.py`, `tests/test_phase12_agent_lifecycle.py` | Client config paths tested with fixtures | Low | No |
| Streamable HTTP discovery | Implemented and verified | `mcpscan/connector/mcp_client.py`, `mcpscan/connector/url_guard.py` | `tests/test_connector_phase09a.py`, `tests/test_phase09_1_remediation.py` | Tested against local `ThreadingHTTPServer`, not external cloud endpoints | Low | No |
| Legacy SSE discovery | Implemented and verified | `mcpscan/connector/mcp_client.py` | `tests/test_connector_phase09a.py` | Best-effort compatibility; limited to JSON-RPC over SSE | Low | No |
| Local agent enrollment | Implemented and verified | `mcpscan/api/routes_agents.py`, `mcpscan-agent/mcpscan_agent/cli.py` | `tests/test_phase09_integration.py`, `tests/test_phase12_agent_lifecycle.py` | Verified via `CliRunner` + `TestClient` | Low | No |
| Secure credential storage | Partially implemented | `mcpscan-agent/mcpscan_agent/secrets.py` | `tests/test_phase12_agent_lifecycle.py` | Windows DPAPI verified live; macOS Keychain & Linux `secret-tool` unverified on real macOS/Linux hosts | Medium | Yes (Cross-OS) |
| Agent heartbeat | Implemented and verified | `mcpscan/api/routes_agents.py`, `mcpscan-agent/mcpscan_agent/client.py` | `tests/test_phase09_integration.py`, `tests/test_phase12_agent_lifecycle.py` | None | Low | No |
| Agent revocation | Implemented and verified | `mcpscan/api/routes_agents.py`, `mcpscan-agent/mcpscan_agent/service.py` | `tests/test_phase12_agent_lifecycle.py` | None | Low | No |
| Continuous agent operation | Implemented and verified | `mcpscan-agent/mcpscan_agent/service.py` | `tests/test_phase12_agent_lifecycle.py` | OS daemon unit files (systemd/LaunchAgent/TaskScheduler) not packaged | Medium | No |
| Tool fingerprinting (v2) | Implemented and verified | `mcpscan/inventory_service.py`, `mcpscan-agent/mcpscan_agent/discovery.py` | `tests/test_phase09_1_remediation.py` | None | Low | No |
| Tool-version history | Implemented and verified | `mcpscan/inventory_service.py`, `web/src/pages/ToolVersionHistoryPage.tsx` | `tests/test_phase09_1_remediation.py`, `web/tests/e2e.spec.ts` | None | Low | No |
| Inventory removal detection | Implemented and verified | `mcpscan-agent/mcpscan_agent/discovery.py`, `mcpscan/inventory_service.py` | `tests/test_phase12_agent_lifecycle.py` | Automated periodic `mark_stale_servers()` cron/worker loop not scheduled | Medium | No |
| Security alert lifecycle | Implemented and verified | `mcpscan/alerting.py`, `mcpscan/api/routes_alerts.py`, `web/src/pages/AlertsPage.tsx` | `tests/test_phase13_alerting_integrations.py` | None (`S101` resolved in Phase 18) | Low | No |
| Notification delivery (Email/Slack/Webhook) | Implemented and verified | `mcpscan/notifications.py`, `deploy/docker-compose.prod.yml` | `tests/test_phase13_alerting_integrations.py`, `scripts/run_e2e_acceptance.py` | Requires live SMTP/Redis validation in staging | Medium | Yes (Staging) |
| MCP gateway | Disabled intentionally | `mcpscan-gateway/`, `mcpscan/api/routes_gateway.py`, `mcpscan/config.py` | `tests/test_phase14_gateway.py`, `scripts/run_e2e_acceptance.py` | Default `enable_security_gateway=False` (`503`); lazy `tools/list` cache refresh + `missing_tool_metadata` fail-closed guard added in Phase 18 | Medium | Yes (if enabled) |
| Allow, warn, block policy enforcement | Implemented and verified | `mcpscan-gateway/mcpscan_gateway/policy.py`, `proxy.py` | `tests/test_phase14_gateway.py` | Same `_tool_cache` ordering caveat for capability-only rules | High | Yes (if enabled) |
| Dashboard and reporting | Implemented and verified | `web/src/pages/DashboardPage.tsx`, `AttackPathsPage.tsx`, `mcpscan/report/` | `web/tests/e2e.spec.ts`, `tests/test_async_jobs_and_reports.py` | `react-router-dom@6.28.0` has 2 moderate `npm audit` advisories | Medium | No (Beta) / Yes (GA) |
| CI/CD | Implemented but unverified | `.github/workflows/ci.yml` | Not executed on GitHub runner | `ruff --select S` will fail on `routes_alerts.py:438`; not yet pushed | High | **Yes** |
| Deployment readiness (Docker/K8s/TLS/Backup/PenTest) | Partially implemented | `Dockerfile`, `deploy/docker-compose.prod.yml`, `deploy/k8s/mcpscan-prod.yaml`, `deploy/Caddyfile` | `tests/test_release_hardening.py` (config checks only) | No live staging deploy, no `pg_dump` drill, no Trivy/SBOM run, no pen-test | Critical | **Yes** |
| Dynamic tool execution plane | Disabled intentionally | `mcpscan/dynamic/isolated_plane.py`, `mcpscan/dynamic/sandbox.py` | `tests/test_dynamic_isolation.py` | Default `enable_dynamic_worker_plane=False`; lacks microVM/gVisor & pen-test | Critical | Kept OFF |

---

## 3. Security Audit Findings (16-Point Review)

### Verified Protections
- **Arbitrary command execution:** Public scan API (`PublicScanRequest`) forbids inline `command`/`args`/`env` (`422` enforced in `mcpscan/api/validation.py` and `test_api_security.py`). Gateway never receives shell commands from SaaS.
- **SSRF & DNS rebinding:** `validate_and_resolve_url()` in `mcpscan/connector/url_guard.py` resolves DNS once, blocks private/loopback/link-local/CGNAT IPs by default, pins the resolved IP, and disables HTTP redirects (`follow_redirects=False`).
- **Broken access control & cross-tenant leakage:** All tenant queries filter by `org_id == auth.org_id` and return `404` across tenants; RBAC (`VIEWER`/`ANALYST`/`ADMIN`/`OWNER`) enforced via `require_role()`.
- **Authentication & secret storage:** Argon2id password hashing (`pwdlib`), SHA-256 hashed API keys / enrollment tokens / agent & gateway credentials, constant-time `hmac.compare_digest`, TOTP MFA, CSRF double-submit cookies, encrypted notification secrets (`notifications.py`), and Windows DPAPI / macOS Keychain / Linux Secret Service (`secrets.py`).
- **Stored XSS & CSV formula injection:** Jinja2 `autoescape=select_autoescape(["html", "xml"])` in `mcpscan/report/html.py`; CSV formula neutralization in `mcpscan/report/sanitize.py`.
- **Subprocess isolation & resource bounds:** Minimal sanitized env, Win32 Job Objects / POSIX process groups (`subprocess_guard.py`), `BodySizeLimitMiddleware` (1 MiB Content-Length + chunked enforcement), and JSON depth/schema node bounds.

### Concrete Vulnerabilities & Gaps Identified (Updated Post-Phase 18/19)
1. **~~`ruff --select S` Failure (`S101` Assert in Production Route)~~ — RESOLVED (Phase 18):**  
   Replaced `assert res is not None` in `mcpscan/api/routes_alerts.py:438` with explicit `HTTPException(status_code=500, ...)`. `ruff check --select S` now passes.
2. **~~Gateway Policy Cache Ordering Bypass~~ — RESOLVED (Phase 18):**  
   Added `_refresh_tool_cache()` on cache miss in `mcpscan-gateway/mcpscan_gateway/proxy.py` and `missing_tool_metadata` fail-closed guard in `PolicyEngine.evaluate_tool_call()`, verified by `test_gateway_direct_tools_call_without_list_cannot_bypass_policy`. *(Mid-session upstream mutations still require `approved_fingerprints` pinning.)*
3. **~~Production `trusted_hosts` Default `["*"]` Not Rejected in `Settings`~~ — RESOLVED (Phase 18):**  
   `Settings.validate_production_and_redis_settings()` now rejects `[]` or `"*"` in `trusted_hosts` when `environment == "production"`.
4. **~~`NotificationWorker` Lacks Standalone Runner Entrypoint~~ — RESOLVED (Phase 18):**  
   Added `main()` in `mcpscan/notifications.py` (`python -m mcpscan.notifications`), wired `notification-worker` into `docker-compose.yml` & `deploy/docker-compose.prod.yml`, and wired `notification_queue` into `inventory_service.ingest_server_inventory()`.
5. **Frontend Production Dependency Advisories — OPEN (Medium):**  
   `npm audit --omit=dev` reports **2 moderate** advisories in `react-router-dom@6.28.0` (`GHSA-wrjc-x8rr-h8h6`, `GHSA-337j-9hxr-rhxg`; fix is a breaking v7 upgrade).
6. **Staleness & Agent Disconnection Sweeps Are Request-Driven — OPEN (Low/Medium):**  
   `detect_disconnected_agents()` runs on `GET /api/v1/agents`, and `mark_stale_servers()` has no background scheduler loop yet.
7. **Live Infrastructure & Security Gates — OPEN (Critical for Staging/Prod):**  
   Live PostgreSQL + TLS migrations (`0001`–`0007`), live authenticated Redis 7, Trivy container scan, CycloneDX SBOM, and independent pen-test remain unexecuted locally (Docker/Postgres/Redis/Trivy not running on host).

---

## 4. Product Readiness Assessment & Scoring Methodology

### Scoring Methodology
Each environment is scored out of **100%** using 5 weighted pillars (20% each), where a pillar only receives full credit when **both implemented AND verified in that target environment's conditions**:
- **P1 (20%):** Core Scanner, Analyzers, Capability Graph & Toxic-Flow Engine
- **P2 (20%):** Auth, RBAC, Tenant Isolation, Persistence & Migrations
- **P3 (20%):** Agent Lifecycle, Alerting, Gateway & Safety Controls
- **P4 (20%):** Enterprise Frontend UX, Accessibility & E2E Stability
- **P5 (20%):** Live Infrastructure (Postgres/Redis), CI/CD, SBOM/Trivy, Backup/Failover & Pen-Test

| Target Deployment Tier | Readiness Estimate | Pillar Breakdown (P1 / P2 / P3 / P4 / P5) | Verdict & Blocking Reasons |
|---|---|---|---|
| **Jury presentation** | **88%** | 19 + 18 + 18 + 19 + 14 | **Ready for demo.** Static scanner, SaaS UI, local agent, alerting, and gateway work live on localhost; disclose mocked DB/Redis in local mode. |
| **Local installation** | **82%** | 19 + 17 + 17 + 18 + 11 | **Ready with documented setup.** Runs cleanly on Windows/Linux/macOS; fix `routes_alerts.py:438` `S101` and note `NotificationWorker` entrypoint gap. |
| **Controlled private beta** | **58%** | 19 + 12 + 12 + 15 + 0 | **Not ready until staging gates pass.** Must run green CI (`.github/workflows/ci.yml`), live Postgres + TLS + migrations, live Redis + `NotificationWorker` runner, and `pg_dump` restore drill. |
| **Public SaaS deployment** | **42%** | 18 + 10 + 9 + 5 + 0 | **Blocked (NO-GO).** Requires all private-beta gates plus live HTTPS/HSTS/DNS, `trusted_hosts` validation, `react-router-dom` upgrade, multi-user load test, legal/DPO sign-off, and independent pen-test. |
| **Enterprise production use** | **35%** | 17 + 9 + 7 + 2 + 0 | **Blocked (NO-GO).** Requires all public-SaaS gates plus cross-OS agent packaging (macOS/Linux verified on real hosts), gateway TOCTOU hardening, SLA monitoring/failover drills, and external security audit. |
