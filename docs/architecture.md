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
