# MCPScan Local Agent Setup (`AGENT_SETUP.md`)

The **MCPScan Agent** (`mcpscan-agent`) is a lightweight, separately deployable CLI and background service that runs on developer workstations or internal servers. It **never** auto-executes unapproved local configs; you explicitly choose which MCP server configurations to approve.

---

## 1. Install the Agent

**Windows (PowerShell):**
```powershell
python -m pip install -e .\mcpscan-agent
.\.venv\Scripts\mcpscan-agent.exe --help
```

**Linux / macOS:**
```bash
python3 -m pip install -e ./mcpscan-agent
mcpscan-agent --help
```

---

## 2. Generate a Short-Lived Enrollment Token
1. Sign in to the MCPScan Web UI.
2. Go to **Connected Agents** -> **Enroll Agent** (`/inventory/agents/enroll`).
3. Click **Generate Short-Lived Enrollment Token** (single-use, expires in 1–60 minutes).

---

## 3. Enroll, Approve & Sync

**Windows (PowerShell):**
```powershell
.\.venv\Scripts\mcpscan-agent.exe enroll --api-url https://your-mcpscan-host --token <ENROLL_TOKEN>
.\.venv\Scripts\mcpscan-agent.exe approve
.\.venv\Scripts\mcpscan-agent.exe sync
```

**Linux / macOS:**
```bash
mcpscan-agent enroll --api-url https://your-mcpscan-host --token <ENROLL_TOKEN>
mcpscan-agent approve
mcpscan-agent sync
```

*(For local HTTP development without TLS, pass `--allow-insecure-http` during `enroll`.)*

---

## 4. Continuous Monitoring Service
Run the background loop to detect new tools, v2 definition drift, executable replacement, and removed server configs (tombstones):

```bash
mcpscan-agent service --interval 60 --trigger-scan
```

---

## 5. Credential Storage & Security Guarantees
- **Windows:** Uses Windows DPAPI (`CryptProtectData`) + restricted file ACLs.
- **macOS:** Uses macOS Keychain (`security`).
- **Linux:** Uses Secret Service (`secret-tool`). Headless Linux servers without a keyring fail closed in production unless explicitly configured with `--allow-insecure-file-cred-store` for non-production testing.
- **Executable Verification:** Each approved stdio server records its resolved executable path and binary/script SHA-256; replacing the binary triggers `ApprovalDriftError` until re-approved.
- **Offline Buffer:** Network outages queue up to `50` bounded batches (`1 MiB`, `7 days` retention) with SHA-256 integrity checks.
