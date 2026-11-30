"""Unit tests for the evaluation harness."""

from __future__ import annotations

from pathlib import Path

from mcpscan.evaluation.harness import EvaluationHarness, RuleMetrics

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_rule_metrics_calculations() -> None:
    m = RuleMetrics(rule_id="TEST-001", true_positives=8, false_positives=2, false_negatives=0)
    assert m.precision == 0.8
    assert m.recall == 1.0
    assert round(m.f1, 4) == 0.8889


def test_evaluation_harness_corpus_load() -> None:
    harness = EvaluationHarness()
    entries = harness.load_corpus(EXAMPLES)
    assert len(entries) >= 5
    assert any(e.name == "benign.mcp" for e in entries)
    assert any(e.name == "poisoned.mcp" for e in entries)


def test_evaluation_harness_run() -> None:
    harness = EvaluationHarness()
    result = harness.evaluate(EXAMPLES)
    assert result.corpus_size >= 5
    assert result.macro_precision >= 0.8
    assert result.macro_recall >= 0.8
    assert result.macro_f1 >= 0.8
    assert "MCP-TP-001" in result.per_rule
    assert "MCP-SCOPE-001" in result.per_rule
    assert "MCP-FLOW-001" in result.per_rule
