# MCPScan Baseline Audit (Phase 01)

**Audit Date:** 2026-11-30  
**Environment:** Windows (`win32`), Python `3.12.1` (`.venv`), `pytest 9.1.1`, `ruff 0.16.10`, `mypy 2.4.0`

## 1. Reproducible Baseline Commands & Results

### Tests & Coverage
Command (run from `18-MCP-Agentic-AI-Supply-Chain-Security-Scanner/`):
```powershell
.\.venv\Scripts\pytest.exe --cov=mcpscan --cov-report=term-missing
```
*Note: In restricted Windows sandboxes that block `socket.socketpair()`, Starlette `TestClient` (`anyio` ProactorEventLoop) blocks; running in standard Windows PowerShell or with socketpair permitted completes in ~7s.*

- **Result:** `30 passed, 1 warning in 6.98s`
- **Warning:** `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.`
- **Coverage:** `69%` total across `mcpscan/` (1405 statements, 377 missed, 376 branches, 56 partial). Note that `.github/workflows/ci.yml` enforces a `>= 80%` line-rate floor (`coverage.xml`), which the baseline fails to meet when `api` and `cli` are omitted or `dynamic/sandbox.py` (21%) and `report/mermaid.py` (2%) are untested.

### Linting (`ruff check .`)
- **Result:** Failed with **43 errors** (unused imports, unsorted imports, `UP045` `Optional[X]` vs `X | None`, `B904` missing `from err`/`from None` in `mcpscan/cli.py`, unused `noqa` directives in `mcpscan/analyzers/semantic.py`).

### Type Checking (`mypy mcpscan`)
- **Result:** Failed with **14 errors in 9 files**:
  - `mcpscan/history/store.py:178`: `Name "Finding" is not defined [name-defined]`
  - `mcpscan/dynamic/atpa.py`: 4 type mismatch errors (`ATPAResult` vs `ToolInvocationResult` variable reuse)
  - `mcpscan/analyzers/semantic.py`: missing sklearn stubs + `None` attribute access
  - `mcpscan/report/html.py:28`: `from_string` arg type `object`
  - `mcpscan/llm/cache.py:27`: `no-any-return`
  - `mcpscan/config.py:38`: unused `type: ignore`
  - `mcpscan/graph/build.py`, `mcpscan/graph/toxic_flow.py`, `mcpscan/report/mermaid.py`: missing `networkx` stubs.

## 2. Existing Features Inventory

- **Discovery (`mcpscan/discovery/`):** Parses MCP JSON/YAML configs and known client configs (`claude_desktop_config.json`, Cursor, etc.).
- **Live Connector (`mcpscan/connector/mcp_client.py`):** Spawns stdio MCP servers and runs JSON-RPC `initialize` + `tools/list`.
- **Analyzers (`mcpscan/analyzers/`):**
  - `SchemaAnalyzer`: Infers capabilities (`READ_SENSITIVE`, `READ_UNTRUSTED`, `EGRESS`, `WRITE_STATE`, `EXECUTE`) and flags dangerous parameters (`MCP-SCOPE-001`, `MCP-SCOPE-002`).
  - `StaticTextAnalyzer`: Regex/heuristic detection for prompt injection (`MCP-TP-001`), hidden Unicode (`MCP-TP-003`), homoglyphs (`MCP-TP-004`), and chat-template special tokens (`MCP-TP-005`).
  - `SemanticAnalyzer`: Optional local TF-IDF cosine similarity against poisoning archetypes (`MCP-TP-002`).
- **Graph Engine (`mcpscan/graph/`):** NetworkX capability graph and cross-server toxic flow search (`MCP-FLOW-001`).
- **Dynamic ATPA (`mcpscan/dynamic/`):** Subprocess/Docker sandbox probing for rug-pulls and conditional poisoning (`MCP-DYN-*`).
- **LLM Judge (`mcpscan/llm/`):** Optional `NullJudge` (default), `OllamaJudge`, `OpenAIJudge`, `ClaudeJudge` with file cache.
- **Rule Catalog & Scoring (`mcpscan/rules/`, `mcpscan/scoring.py`):** YAML catalog (`catalog_version: "2026.1"`), OWASP MCP Top 10 mapping, 0–100 risk score.
- **Reporting (`mcpscan/report/`):** SARIF 2.1.0, self-contained HTML (Jinja2), Mermaid graph, CLI Rich table, JSON.
- **History & Evaluation (`mcpscan/history/`, `mcpscan/evaluation/`):** SQLite scan history store with drift detection (`MCP-DRIFT-001`) and benchmark evaluation harness.
- **CLI (`mcpscan/cli.py`) & API (`mcpscan/api/app.py`):** Typer CLI (`scan`, `watch`, `history`, `diff`, `evaluate`, `rules`, `version`) and FastAPI app (`/healthz`, `/api/v1/rules`, `/api/v1/scans`, `/api/v1/scans/sarif`).

## 3. Broken Behaviors & Security Boundaries Found

| Area | Finding | Risk |
|---|---|---|
| **Public API Command Execution** | `POST /api/v1/scans` and `/api/v1/scans/sarif` accept `ServerModel` with `command`, `args`, `env`. If `tools` is empty and `command` is set, `Scanner.scan_servers()` calls `enumerate_server_tools(server)`, executing arbitrary OS commands on the API server. | **CRITICAL (RCE)** |
| **No API Authentication** | `/api/v1/*` endpoints have zero authentication or fail-closed guard. | **CRITICAL** |
| **No Request Body Size Limit** | Neither `Content-Length` nor chunked transfer bodies are bounded; attackers can OOM the API server. | **HIGH (DoS)** |
| **Unbounded JSON / Schema Complexity** | Deeply nested JSON schemas, huge tool lists, or multi-MB tool descriptions are accepted without bounds or timeouts. | **HIGH (DoS)** |
| **Silent Exception Swallowing** | `Scanner.scan_servers` catches `Exception` around ATPA with `pass`; `enumerate_server_tools` catches `Exception` with `pass`; `LLMJudge` catches errors silently. Failures are invisible in `ScanResult`. | **MEDIUM** |
| **No Scan Completeness Metadata** | `ScanResult` does not record `rule_catalog_version`, `completeness`, `skipped_checks`, or `errors`. | **MEDIUM** |
| **Unredacted Logging / Error Handling** | No structured logging with credential/payload redaction or safe global exception handler on the API. | **MEDIUM** |
| **Metadata Inconsistencies** | `README.md` claims Python `3.10+` and `License: MIT`, while `pyproject.toml` specifies `requires-python = ">=3.11"` and `Apache-2.0`, with placeholder `your-org` URLs. | **LOW** |
| **Unpinned Dependencies** | `pyproject.toml` uses open lower bounds (`>=`) without a lockfile. | **MEDIUM** |
