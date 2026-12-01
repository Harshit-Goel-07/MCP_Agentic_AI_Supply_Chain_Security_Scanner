# MCPScan — Phase 18 Remediation Evidence (`docs/REMEDIATION_EVIDENCE.md`)

**Date:** 2026-12-01  
**Scope:** Targeted remediation of verified P0/P1 release blockers from `docs/FINAL_PRODUCT_AUDIT.md`, plus two real-world integration defects uncovered during Phase 19 E2E acceptance testing.

---

## 1. Remediated Issues

### 1.1 P0 — Gateway Policy Cache Ordering / Uncached `tools/call` Bypass
- **Root Cause:** `MCPGatewayRuntime._tool_cache` was populated only during `tools/list`. Calling `tools/call` directly without `tools/list` left `tool_meta=None`, allowing capability/risk-based `BLOCK` rules to be skipped. In addition, `PolicyEngine.evaluate_tool_call()` did not fail closed when metadata was missing for capability/risk/fingerprint rules.
- **Affected Files:**
  - `mcpscan-gateway/mcpscan_gateway/proxy.py` (`_cache_tools_from_list_result`, `_refresh_tool_cache`, `handle_jsonrpc`)
  - `mcpscan-gateway/mcpscan_gateway/policy.py` (`PolicyEngine.evaluate_tool_call`)
- **Minimal Fix:**
  - Added paginated lazy refresh `_refresh_tool_cache()` on cache miss in `tools/call` when `policy_sync_healthy` is `True`.
  - In `PolicyEngine.evaluate_tool_call()` (`failure_mode="fail_closed"`), if `tool_meta is None` and any enabled non-exception rule requires `capability`, `min_risk_level`, or `approved_fingerprint`, return `PolicyDecision("BLOCK", ..., "missing_tool_metadata")`.
- **Regression Test:** `tests/test_phase14_gateway.py::test_gateway_direct_tools_call_without_list_cannot_bypass_policy`

### 1.2 P0/P1 — `ruff --select S` Failure (`S101` Assert in Production Route)
- **Root Cause:** `mcpscan/api/routes_alerts.py:438` used `assert res is not None`, which is stripped under `python -O` and fails `ruff check --select S`.
- **Affected File:** `mcpscan/api/routes_alerts.py`
- **Minimal Fix:** Replaced `assert res is not None` with `if res is None: raise HTTPException(status_code=500, detail="Notification delivery record missing after flush.")`.
- **Verification:** `ruff check --select S mcpscan/api mcpscan/auth mcpscan/db mcpscan/worker.py mcpscan/scanner.py mcpscan/notifications.py` → `All checks passed!`.

### 1.3 P0/P1 — Production `trusted_hosts` Wildcard Validation
- **Root Cause:** `Settings.trusted_hosts` defaulted to `["*"]`, and `Settings.validate_production_and_redis_settings()` did not reject `["*"]` or `[]` when `environment == "production"`.
- **Affected File:** `mcpscan/config.py`
- **Minimal Fix:** Added production check in `validate_production_and_redis_settings()` raising `ValueError` if `not self.trusted_hosts or "*" in self.trusted_hosts`.
- **Regression Test:** `tests/test_release_hardening.py::test_production_settings_reject_null_email_and_insecure_flags` (extended with `{"trusted_hosts": ["*"]}` and `{"trusted_hosts": []}`).

### 1.4 P1 — `NotificationWorker` Standalone Runner Entrypoint & Compose Service
- **Root Cause:** `mcpscan/notifications.py` implemented `NotificationWorker.process_one()`, but lacked a `main()` runner loop and Compose service definition to drain `mcpscan:notifications:queue`.
- **Affected Files:**
  - `mcpscan/notifications.py` (`main()` and `if __name__ == "__main__"`)
  - `docker-compose.yml` (`notification-worker` service)
  - `deploy/docker-compose.prod.yml` (`notification-worker` service on `app_net` + `data_net`)
- **Verification:** Covered by `tests/test_phase13_alerting_integrations.py` and exercised end-to-end via `NotificationWorker.process_one()` in `scripts/run_e2e_acceptance.py` (Scenario D).

### 1.5 P1 (Uncovered in Phase 19) — Agent Inventory Alerts Not Enqueued for Notifications
- **Root Cause:** `ingest_server_inventory()` and `_emit_alert()` in `mcpscan/inventory_service.py` did not accept or forward `notification_queue`, and `mcpscan/api/routes_inventory.py` did not pass `request.app.state.notification_queue`. Alerts were created in DB but never queued to Redis.
- **Affected Files:** `mcpscan/inventory_service.py`, `mcpscan/api/routes_inventory.py`
- **Minimal Fix:** Threaded optional `notification_queue` into `_emit_alert()` and `ingest_server_inventory()`, and passed `getattr(request.app.state, "notification_queue", None)` in `agent_submit_inventory()`.
- **Regression Verification:** Verified live in `scripts/run_e2e_acceptance.py` Scenario D (agent tool change → alert created → queued → delivered via signed HMAC webhook).

### 1.6 P1 (Uncovered in Phase 19) — FastAPI Auth Post-Response Commit Race
- **Root Cause:** `get_db()` commits in its `yield` teardown block *after* the ASGI response is sent; sequential TCP clients immediately calling `/auth/login` after `/auth/verify-email` or calling authenticated routes after `/auth/login` could observe uncommitted state.
- **Affected File:** `mcpscan/api/routes_auth.py`
- **Minimal Fix:** Added explicit `db.commit()` before returning in `register`, `verify_email`, and `login`.

---

## 2. Explicit Security & Control Verification Checklist

| Requirement | Verified Status | Evidence |
|---|---|---|
| Public API endpoints cannot execute arbitrary commands | **Verified** | `mcpscan/api/validation.py` rejects inline `command`/`args`/`env` (`422`); `tests/test_api_security.py`. |
| Local agent approval cannot be bypassed by changing config/executable | **Verified** | `compute_server_config_fingerprint` + `compute_runtime_binary_fingerprint` + `ApprovalDriftError`; `tests/test_phase12_agent_lifecycle.py`. |
| Remote connections respect destination authorization & SSRF protections | **Verified** | `validate_and_resolve_url()` blocks private/loopback/link-local IPs, pins DNS, disables redirects (`tests/test_connector_phase09a.py`). |
| Customer credentials are securely stored | **Verified** | Argon2id passwords, SHA-256 hashed tokens/keys, encrypted channel secrets, Windows DPAPI (`secrets.py`). *macOS/Linux native keychains unverified on live macOS/Linux hosts.* |
| Every customer-owned resource is tenant-scoped | **Verified** | `org_id == auth.org_id` + `404` across tenants; verified in `tests/test_tenant_auth_db.py`, `test_phase13_alerting_integrations.py`, and Phase 19 Scenario F. |
| Tool-definition changes invalidate relevant approvals | **Verified** | `fingerprint_v2` drift guard in `PolicyEngine` + `MCPToolVersion` increment; verified in `tests/test_phase14_gateway.py` and Phase 19 Scenario E. |
| Gateway `BLOCK` decisions prevent requests from reaching upstream servers | **Verified** | Upstream call counter unchanged on `BLOCK` (`-32003`) in `tests/test_phase14_gateway.py` and Phase 19 Scenario E. |
| Sensitive tool arguments are not logged by default | **Verified** | `extract_redacted_arg_keys()` stores only `[SENSITIVE_REDACTED]`/`[REDACTED]` keys; asserted against `"SECRET_VAL"` in `test_phase14_gateway.py` & Phase 19 Scenario E. |
| Dynamic execution remains disabled unless isolation is independently verified | **Verified** | `Settings.enable_dynamic_worker_plane` defaults to `False` (`mcpscan/config.py`). |
| Scanner failures and skipped checks are visible to users | **Verified** | `ScanJob.errors_json` & `ScanResult.errors` surfaced via API/UI (`tests/test_async_jobs_and_reports.py`, `tests/test_phase12_agent_lifecycle.py`). |
| Production email and Redis configurations work | **Partially Verified** | Fail-fast config validation, SMTP/HTTP senders (mocked), and `docker-compose.prod.yml` verified; **live PostgreSQL + TLS & live authenticated Redis 7 remain unverified locally** (pending CI/staging). |

---

## 3. Execution Evidence (After Final Edits)

- `ruff check mcpscan tests mcpscan-agent/mcpscan_agent mcpscan-gateway/mcpscan_gateway scripts/run_e2e_acceptance.py` → `All checks passed!`
- `ruff check --select S mcpscan/api mcpscan/auth mcpscan/db mcpscan/worker.py mcpscan/scanner.py mcpscan/notifications.py` → `All checks passed!`
- `mypy mcpscan mcpscan-agent/mcpscan_agent mcpscan-gateway/mcpscan_gateway` → `Success: no issues found in 88 source files`
- `pytest tests/test_phase14_gateway.py tests/test_release_hardening.py -x -v --tb=short` → `9 passed in 10.06s`
- `cd web && npm run build` → `tsc -b && vite build` succeeded (`built in 10.55s`)
- `cd web && npm run test:e2e` → `1 passed (11.2s)`
- **Still Open / Unresolved:** `react-router-dom@6.28.0` 2 moderate `npm audit` advisories (requires breaking v7 upgrade); live PostgreSQL + Redis + Trivy + SBOM execution pending Docker/CI runner.
