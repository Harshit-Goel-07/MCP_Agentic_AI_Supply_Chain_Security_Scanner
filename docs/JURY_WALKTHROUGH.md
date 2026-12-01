# MCPScan 10-Minute Jury Walkthrough

## Minute 0–2: Clean vs Poisoned Manifest (CLI)
```powershell
# 1. Clean baseline (exits 0)
.\.venv\Scripts\mcpscan.exe scan --targets examples/benign.mcp.json

# 2. Poisoned manifest with prompt injection + cross-server flow (exits 1)
.\.venv\Scripts\mcpscan.exe scan --targets examples/poisoned.mcp.json
```

## Minute 2–4: Cross-Tool Graph Paths with Explicit Caveats
1. Launch the local SaaS stack:
   ```powershell
   .\.venv\Scripts\python.exe web\tests\e2e_server.py
   ```
2. Open `http://127.0.0.1:8099`, sign up, verify email, and open **New Scan**.
3. Try pasting `{"servers":[{"name":"evil","command":"whoami","tools":[]}]}` -> show inline rejection (and backend `422` protection).
4. Click **Cross-Server Exfiltration** -> **Run Static Scan**.
5. Open the **Cross-Tool Attack Paths** tab and point out the explicit label: **Potential (Inferred from Static Capabilities)** along with the stated assumptions (`shared_agent_context`, `egress_policy_unrestricted`, `data_format_compatible`).

## Minute 4–7: Remediation, Rescan & Historical Comparison
1. In **Findings**, click **Copy remediation** and download the **SARIF** or **HTML** report (note `securityLevel: "strict"` and CSP headers).
2. Run a second scan using the **Benign Calculator** fixture.
3. Open **Compare** (`/compare`), select the poisoned scan as Base and benign scan as Head, and show the `risk_score_delta` and **Resolved Findings**.

## Minute 7–9: Organization-Scoped API Keys & CI/CD Integration
1. Open **API Keys** (`/settings/keys`), create an `analyst` key (`mcps_live_...`), and show that only its SHA-256 hash is stored in the database.
2. Show `.github/workflows/ci.yml` (`self-scan` uploading `mcpscan.sarif` to GitHub Code Scanning).

## Minute 9–10: Reproducible Benchmark & Security Gates
```powershell
.\.venv\Scripts\mcpscan.exe evaluate --corpus tests/benchmark_corpus --semantic
```
Review `docs/RELEASE_EVIDENCE.md` highlighting what is verified (`65/65` tests, `mypy` clean, Playwright E2E) and what remains gated before public launch (staging TLS, `pg_dump` drill, Trivy SBOM, and pen-test for optional dynamic worker).
