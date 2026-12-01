# Architecture — MCPScan

## Architectural Goals

- **Modular analyzers**: static, semantic, graph, and dynamic engines are pluggable.
- **Deterministic core, optional AI**: heuristics run without network; LLM judge is opt-in.
- **CI-native**: every run can emit SARIF for code-scanning gates.
- **Safe by default**: dynamic analysis is fully sandboxed and network-egress controlled.

## Component View

```mermaid
flowchart LR
    subgraph Ingest
      DISC[Config Discovery]
      CONN[MCP Connector/SDK]
    end
    subgraph Analyzers
      STAT[Static Analyzer]
      SEM[Semantic Analyzer]
      GRAPH[Capability-Graph Engine]
      DYN[Dynamic Sandbox]
    end
    subgraph Core
      NORM[Normalizer → Tool Model]
      RULES[OWASP MCP Rule Engine]
      SCORE[Risk Scorer]
    end
    subgraph Output
      SARIF[SARIF Writer]
      HTML[HTML Report]
      API[FastAPI Service]
    end

    DISC --> CONN --> NORM
    NORM --> STAT --> RULES
    NORM --> SEM --> RULES
    NORM --> GRAPH --> RULES
    NORM --> DYN --> RULES
    RULES --> SCORE --> SARIF
    SCORE --> HTML
    SCORE --> API
```

## Analyzer Responsibilities

| Analyzer | Detects | Technique |
|----------|---------|-----------|
| Static | Hidden Unicode, homoglyphs, special-token injection, excessive scopes, injection phrasing | Regex, unicodedata, schema heuristics |
| Semantic | Paraphrased poisoning, jailbreak phrasing | TF-IDF similarity to attack archetypes + LLM judge |
| Capability graph | Cross-server toxic flows (read+egress chains) | Capability tagging + reachability search |
| Dynamic (ATPA) | Rug-pull/time-bomb tools, runtime behavior drift | Sandbox invocation, behavioral profiling |

## Trust Boundaries

```mermaid
flowchart LR
    subgraph Trusted
      USER[User Intent]
      AGENT[Agent Model]
    end
    subgraph Semi-Trusted
      TOOLS[MCP Tools/Servers]
    end
    subgraph Untrusted
      EXT[External Data / Web / Files]
    end
    USER --> AGENT
    AGENT <-->|tool calls| TOOLS
    TOOLS <-->|reads| EXT
    EXT -. injection .-> AGENT
```

## Threat Model → Detection Mapping

| Attack | Detector | OWASP MCP |
|--------|----------|-----------|
| Tool poisoning | static_text + semantic + LLM judge | MCP-01 |
| Prompt injection | semantic + flow analysis | MCP-02 |
| Hidden Unicode / homoglyph | static_text | MCP-03 |
| Special-token injection | static_text | MCP-03 |
| Excessive scope | schema analyzer | MCP-04 |
| Rug-pull / time-bomb | dynamic ATPA + drift diff | MCP-05 |
| Cross-server toxic flow | capability graph | MCP-06 |
| Confused deputy | graph + scope analysis | MCP-07 |

## Technology Decisions

- **Python-first core** for ecosystem compatibility.
- **NetworkX in-process** for scan-time graph ops; **Neo4j** optional for persistence.
- **LLM optional & isolated** behind an interface so runs are reproducible offline.
- **SARIF 2.1** as the primary machine format for CI/code-scanning.
- **SQLite** for local scan history (zero-config persistence).


## Phase 09: Customer Agent & Versioned Inventory Architecture

1. **Customer Boundary (`mcpscan-agent`)**: Runs in the customer environment with least privilege, reads client configs read-only, enumerates only explicitly approved servers (`initialize` + `tools/list`), strips `env` and credentials, and submits sanitized metadata over HTTPS using rotating `X-Agent-Credential` headers.
2. **Control Plane (`routes_agents.py`, `routes_inventory.py`)**: Enforces org-scoped RBAC, short-lived hashed enrollment tokens, Redis rate limits, and audit logging (`AuditEvent`).
3. **Versioned Inventory (`0004_inventory_and_agents`)**: Stores `MCPAgent`, `MCPServer`, `MCPServerConnection`, `MCPTool`, `MCPToolVersion`, `MCPInventorySnapshot`, and `MCPDiscoveryRun` with strict `org_id` isolation.
4. **Unified Detection Engine (`inventory_service.py`)**: Feeds discovered tools into `Scanner(allow_live_enumeration=False, enable_dynamic=False)` so CLI, JSON upload, and agent-discovered servers produce identical findings and SARIF/HTML reports.

## Phase 09.1 Remediation Architecture
- **Subprocess Guard (`mcpscan/connector/subprocess_guard.py`)**: Minimal environment, explicit `allowed_env_keys`, concurrent stdout/stderr draining, Win32 Job Objects / POSIX process groups, and `ExecutionAuditRecord`. Subprocess isolation is explicitly documented as non-equivalent to a VM or container.
- **Multi-Agent Identity & v2 Fingerprints (`0005_remediation_identity_alerts`)**: `MCPServer` uses `uq_mcp_server_org_instance` (`instance_key` + `logical_group`) so multiple agents reporting the same server name stay distinct; `MCPTool` / `MCPToolVersion` store v2 fingerprints covering `name`, `title`, `description`, `input_schema`, `output_schema`, and `annotations`.
- **Non-Blocking Inventory Assessments & Alerts**: `POST /api/v1/inventory/servers/{id}/scan` enqueues jobs to `RedisJobQueue` (`202 Accepted`) for `ScanWorker`; `SecurityAlert` (`routes_alerts.py`) tracks `open`/`acknowledged`/`resolved`/`suppressed` alerts per tenant.
