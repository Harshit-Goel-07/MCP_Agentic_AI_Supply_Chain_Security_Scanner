# Evaluation & Empirical Study

## Research Questions

1. What fraction of real MCP servers carry poisoning/injection risks?
2. Can a capability graph reliably surface cross-server exfiltration chains?
3. Can behavioral (ATPA) testing catch time-bomb/rug-pull tools that static analysis misses?

## Metrics

- **Detection**: precision, recall, F1 per detector and per OWASP MCP id.
- **Graph**: toxic-flow recall vs. hand-labeled chains; false-chain rate.
- **Behavioral**: rug-pull detection rate; iterations-to-detect.
- **Performance**: static latency/tool; end-to-end scan time.

## Running the Evaluation

```bash
# Run the built-in evaluation harness
mcpscan evaluate --corpus examples/ --output eval-results.json

# Compare detectors (ablation study)
mcpscan evaluate --corpus examples/ --disable-semantic --output eval-static-only.json
```

See `mcpscan/evaluation/` for the harness implementation.
