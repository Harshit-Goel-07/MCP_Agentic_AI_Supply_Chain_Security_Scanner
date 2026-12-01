# MCPScan Quickstart

MCPScan protects AI agents that connect to Model Context Protocol (MCP) tools. It checks tool descriptions for hidden prompt injections, tracks which servers and tools exist across your team, alerts you when a tool changes unexpectedly, and can optionally block risky tool calls through a customer-hosted gateway.

---

## Option 1: Docker Compose (Fastest Full Stack)

Starts **PostgreSQL 16**, **Redis 7**, the **FastAPI backend** (`:8080`), **ScanWorker**, and **NotificationWorker**:

```bash
docker compose up -d --build
docker compose exec api alembic upgrade head
```

Verify readiness:
```bash
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/readyz
```

Start the frontend UI (`http://127.0.0.1:5173`):
```bash
cd web
npm ci
npm run dev
```

---

## Option 2: Windows (PowerShell, Local Python + Node)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev,api,semantic]"
python -m pip install -e .\mcpscan-agent
python -m pip install -e .\mcpscan-gateway

$env:MCPSCAN_ENVIRONMENT = "development"
$env:MCPSCAN_COOKIE_SECURE = "false"
$env:MCPSCAN_DEV_RETURN_EMAIL_TOKENS = "true"

.\.venv\Scripts\uvicorn.exe mcpscan.api.app:app --host 127.0.0.1 --port 8080 --reload
```

In a second PowerShell terminal:
```powershell
cd web
npm ci
npm run dev
```

---

## Option 3: Linux / macOS (Local Python + Node)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev,api,semantic]"
python -m pip install -e ./mcpscan-agent
python -m pip install -e ./mcpscan-gateway

export MCPSCAN_ENVIRONMENT=development
export MCPSCAN_COOKIE_SECURE=false
export MCPSCAN_DEV_RETURN_EMAIL_TOKENS=true

uvicorn mcpscan.api.app:app --host 127.0.0.1 --port 8080 --reload
```

In a second terminal:
```bash
cd web
npm ci
npm run dev
```

---

## Next Steps
- **New users:** Open `http://127.0.0.1:5173`, click **Get Started**, register, verify email, and follow the **Getting Started** checklist.
- **Connect local MCP tools:** Follow [`AGENT_SETUP.md`](./AGENT_SETUP.md).
- **Enforce runtime tool policies:** Follow [`GATEWAY_SETUP.md`](./GATEWAY_SETUP.md).
- **Deploy to staging/public beta:** Follow [`DEPLOYMENT_RUNBOOK.md`](./DEPLOYMENT_RUNBOOK.md).
