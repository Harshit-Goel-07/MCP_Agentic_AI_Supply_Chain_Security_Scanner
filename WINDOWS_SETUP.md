# Windows Local Setup Guide (`WINDOWS_SETUP.md`)

## Prerequisites
- **Python 3.11 or 3.12** (`python --version`)
- **Node.js 22+** (`node --version`)
- **Docker Desktop** (optional, required only for local PostgreSQL + Redis containers)

## 1. Python Virtual Environment & Dependencies
Run from `18-MCP-Agentic-AI-Supply-Chain-Security-Scanner`:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,api,semantic]"
```

## 2. Build Frontend (`web/`)
```powershell
cd web
npm install --no-audit --no-fund
npm run build
cd ..
```

## 3. Run Backend & E2E Tests
```powershell
# Backend unit, security, tenant-isolation, migration, and load tests
.\.venv\Scripts\pytest.exe -v

# Type checking & security linting
.\.venv\Scripts\mypy.exe mcpscan
.\.venv\Scripts\ruff.exe check --select S mcpscan/api mcpscan/auth mcpscan/db mcpscan/worker.py mcpscan/scanner.py

# Playwright browser E2E (installs Chromium once if needed)
cd web
npx playwright install chromium
npm run test:e2e
cd ..
```

## 4. Run Local SaaS Stack (Single-Origin UI + API + Worker)
For quick local testing with SQLite + in-process worker:
```powershell
.\.venv\Scripts\python.exe web\tests\e2e_server.py
# Open http://127.0.0.1:8099 in your browser
```

For full PostgreSQL + Redis via Docker Compose:
```powershell
docker compose up --build -d postgres redis api worker
.\.venv\Scripts\alembic.exe -c alembic.ini upgrade head
```

## 5. Common Windows Errors & Fixes
- **`ExecutionPolicy` blocks `Activate.ps1`:** Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` or invoke `.\.venv\Scripts\python.exe` directly.
- **`npm install` fails with `E404 rollup`:** Ensure `web/package.json` includes `"overrides": { "rollup": "4.24.0" }`.
- **Browser cookies not sent on `http://localhost`:** Set `$env:MCPSCAN_COOKIE_SECURE = "false"` in local HTTP dev (must be `"true"` in HTTPS production).


## 6. MCPScan Agent Setup & Verification (Phase 09)
```powershell
# 1. Install MCPScan Agent in editable mode
.\.venv\Scripts\python.exe -m pip install --no-deps -e ./mcpscan-agent

# 2. Discover local MCP client configs (read-only)
.\.venv\Scripts\mcpscan-agent.exe discover --config examples\live.mcp.json

# 3. Approve a server for inspection
.\.venv\Scripts\mcpscan-agent.exe approve --server <SERVER_NAME> --config examples\live.mcp.json

# 4. Enroll with a short-lived token generated in the Web UI (/inventory/agents/enroll)
.\.venv\Scripts\mcpscan-agent.exe enroll --api-url http://127.0.0.1:8099 --token <ENROLLMENT_TOKEN> --name my-pc

# 5. Sync discovered tools & trigger security assessment
.\.venv\Scripts\mcpscan-agent.exe sync --scan
```

## 7. Phase 09.1 Agent Hardening Commands
```powershell
# Approve with explicit confirmation & optional env allowlist / private endpoint flag
.\.venv\Scripts\mcpscan-agent.exe approve --server <SERVER_NAME> --config examples\live.mcp.json --yes

# Revoke a local server approval
.\.venv\Scripts\mcpscan-agent.exe revoke-approval --server <SERVER_NAME>

# Enroll against local HTTP dev (HTTPS required for non-local hosts)
.\.venv\Scripts\mcpscan-agent.exe enroll --api-url http://127.0.0.1:8099 --token <ENROLLMENT_TOKEN> --name my-pc

# Run opt-in continuous background agent service (inspects only approved servers)
.\.venv\Scripts\mcpscan-agent.exe run --interval 60 --scan
```

## 8. Phase 12 Lifecycle, DPAPI & Diagnostics (Windows)
- Agent credentials are encrypted with **Windows DPAPI** (`CryptProtectData` / `CryptUnprotectData`) in `%USERPROFILE%\.mcpscan-agent\credential.dpapi` and protected with user-only ACLs (`icacls`).
- Replacing an approved executable or script invalidates its SHA-256 fingerprint and requires re-approval.
- Removing an approved server from a client config emits an explicit inventory tombstone on the next `sync` or background cycle; temporary unreadable/locked files report `unreadable` without removing tools.

```powershell
# Disambiguate duplicate server names across configs
.\.venv\Scripts\mcpscan-agent.exe approve --server <SERVER_NAME> --source examples\live.mcp.json --yes

# Check local agent health (JSON) & run diagnostics
.\.venv\Scripts\mcpscan-agent.exe health --json
.\.venv\Scripts\mcpscan-agent.exe doctor
```
