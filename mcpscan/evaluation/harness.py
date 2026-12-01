"""Evaluation harness for measuring scanner accuracy, latency, and error rates.

Runs the scanner against a labeled corpus where each example declares the expected
rule_ids that should fire. Computes per-rule and aggregate precision, recall, F1,
FPR/FNR, Wilson 95% confidence intervals, p50/p95 latency, cost per scan, and
layer-separated outputs (deterministic, semantic, llm_assisted, graph_only).
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcpscan.config import LLMProvider, Settings
from mcpscan.models import Finding
from mcpscan.scanner import Scanner


def _wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute a 95% Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _classify_layer(finding: Finding, *, is_chain: bool = False) -> str:
    if is_chain or finding.rule_id.startswith("MCP-FLOW-"):
        return "graph_only"
    if finding.ai_assisted:
        if "nearest_archetype" in finding.evidence:
            return "semantic"
        return "llm_assisted"
    return "deterministic"


@dataclass
class RuleMetrics:
    """Precision/recall/F1 for a single rule ID."""

    rule_id: str
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "tp": self.true_positives,
            "fp": self.false_positives,
            "fn": self.false_negatives,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
        }


@dataclass
class EvaluationResult:
    """Aggregate evaluation metrics across all corpus entries."""

    corpus_size: int = 0
    per_rule: dict[str, RuleMetrics] = field(default_factory=dict)
    per_example: list[dict[str, Any]] = field(default_factory=list)
    latencies_ms: list[float] = field(default_factory=list)
    layer_counts: dict[str, int] = field(
        default_factory=lambda: {
            "deterministic": 0,
            "semantic": 0,
            "llm_assisted": 0,
            "graph_only": 0,
        }
    )
    example_tp: int = 0
    example_fp: int = 0
    example_fn: int = 0
    example_tn: int = 0
    cost_per_scan_usd: float = 0.0

    @property
    def macro_precision(self) -> float:
        scores = [
            m.precision for m in self.per_rule.values() if m.true_positives + m.false_positives > 0
        ]
        return sum(scores) / len(scores) if scores else 0.0

    @property
    def macro_recall(self) -> float:
        scores = [
            m.recall for m in self.per_rule.values() if m.true_positives + m.false_negatives > 0
        ]
        return sum(scores) / len(scores) if scores else 0.0

    @property
    def macro_f1(self) -> float:
        p, r = self.macro_precision, self.macro_recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    @property
    def false_positive_rate(self) -> float:
        denom = self.example_fp + self.example_tn
        return self.example_fp / denom if denom > 0 else 0.0

    @property
    def false_negative_rate(self) -> float:
        denom = self.example_fn + self.example_tp
        return self.example_fn / denom if denom > 0 else 0.0

    @property
    def p50_latency_ms(self) -> float:
        return _percentile(self.latencies_ms, 50.0)

    @property
    def p95_latency_ms(self) -> float:
        return _percentile(self.latencies_ms, 95.0)

    def to_dict(self) -> dict[str, Any]:
        total_pos = self.example_tp + self.example_fn
        total_pred_pos = self.example_tp + self.example_fp
        return {
            "corpus_size": self.corpus_size,
            "macro_precision": round(self.macro_precision, 4),
            "macro_recall": round(self.macro_recall, 4),
            "macro_f1": round(self.macro_f1, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "false_negative_rate": round(self.false_negative_rate, 4),
            "precision_ci_95": _wilson_ci(self.example_tp, total_pred_pos),
            "recall_ci_95": _wilson_ci(self.example_tp, total_pos),
            "p50_latency_ms": self.p50_latency_ms,
            "p95_latency_ms": self.p95_latency_ms,
            "cost_per_scan_usd": self.cost_per_scan_usd,
            "by_layer": dict(self.layer_counts),
            "dataset_limitations": (
                "Metrics are computed on a finite labeled corpus and reflect static/local "
                "capabilities only; they do not guarantee 100% detection on unseen obfuscation "
                "or runtime-only attacks."
            ),
            "per_rule": {k: v.to_dict() for k, v in sorted(self.per_rule.items())},
            "per_example": self.per_example,
        }


@dataclass
class CorpusEntry:
    """A single labeled example in the evaluation corpus."""

    name: str
    config_path: Path
    expected_rule_ids: set[str]
    expect_chains: bool = False
    min_risk_score: int = 0
    max_risk_score: int = 100
    category: str = "general"


class EvaluationHarness:
    """Run the scanner against a labeled corpus and compute metrics."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or Settings()

    def load_corpus(self, corpus_dir: Path) -> list[CorpusEntry]:
        """Load evaluation corpus from a directory."""
        entries: list[CorpusEntry] = []
        for config_path in sorted(corpus_dir.glob("*.mcp.json")):
            labels_path = config_path.with_suffix("").with_suffix(".labels.json")

            if labels_path.is_file():
                try:
                    labels = json.loads(labels_path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    labels = {}
            else:
                labels = self._infer_labels(config_path)

            entries.append(
                CorpusEntry(
                    name=config_path.stem,
                    config_path=config_path,
                    expected_rule_ids=set(labels.get("expected_rules", [])),
                    expect_chains=labels.get("expect_chains", False),
                    min_risk_score=labels.get("min_risk_score", 0),
                    max_risk_score=labels.get("max_risk_score", 100),
                    category=str(labels.get("category", "general")),
                )
            )
        return entries

    def evaluate(self, corpus_dir: Path) -> EvaluationResult:
        """Run evaluation against all corpus entries."""
        entries = self.load_corpus(corpus_dir)
        cost = 0.0 if self._settings.llm_provider == LLMProvider.NONE else 0.002
        result = EvaluationResult(corpus_size=len(entries), cost_per_scan_usd=cost)

        scanner = Scanner(settings=self._settings)

        for entry in entries:
            t0 = time.perf_counter()
            scan_result = scanner.scan_targets([entry.config_path])
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            result.latencies_ms.append(elapsed_ms)

            layer_rules: dict[str, set[str]] = {
                "deterministic": set(),
                "semantic": set(),
                "llm_assisted": set(),
                "graph_only": set(),
            }
            for f in scan_result.findings:
                layer = _classify_layer(f, is_chain=False)
                result.layer_counts[layer] += 1
                layer_rules[layer].add(f.rule_id)
            for c in scan_result.chains:
                cf = c.as_finding()
                result.layer_counts["graph_only"] += 1
                layer_rules["graph_only"].add(cf.rule_id)

            detected_rules = {f.rule_id for f in scan_result.all_findings()}
            tp = detected_rules & entry.expected_rule_ids
            fp = detected_rules - entry.expected_rule_ids
            fn = entry.expected_rule_ids - detected_rules

            # Example-level confusion counts for FPR / FNR
            is_expected_malicious = bool(entry.expected_rule_ids)
            is_detected_malicious = bool(detected_rules)
            if is_expected_malicious and is_detected_malicious:
                result.example_tp += 1
            elif not is_expected_malicious and is_detected_malicious:
                result.example_fp += 1
            elif is_expected_malicious and not is_detected_malicious:
                result.example_fn += 1
            else:
                result.example_tn += 1

            example_result: dict[str, Any] = {
                "name": entry.name,
                "category": entry.category,
                "expected": sorted(entry.expected_rule_ids),
                "detected": sorted(detected_rules),
                "by_layer": {k: sorted(v) for k, v in layer_rules.items()},
                "true_positives": sorted(tp),
                "false_positives": sorted(fp),
                "false_negatives": sorted(fn),
                "risk_score": scan_result.risk_score,
                "latency_ms": round(elapsed_ms, 3),
                "chains_found": len(scan_result.chains),
                "chains_expected": entry.expect_chains,
            }

            if scan_result.risk_score < entry.min_risk_score:
                example_result["risk_score_warning"] = (
                    f"Below expected minimum ({entry.min_risk_score})"
                )
            if scan_result.risk_score > entry.max_risk_score:
                example_result["risk_score_warning"] = (
                    f"Above expected maximum ({entry.max_risk_score})"
                )

            result.per_example.append(example_result)

            for rule_id in tp:
                result.per_rule.setdefault(rule_id, RuleMetrics(rule_id=rule_id))
                result.per_rule[rule_id].true_positives += 1
            for rule_id in fp:
                result.per_rule.setdefault(rule_id, RuleMetrics(rule_id=rule_id))
                result.per_rule[rule_id].false_positives += 1
            for rule_id in fn:
                result.per_rule.setdefault(rule_id, RuleMetrics(rule_id=rule_id))
                result.per_rule[rule_id].false_negatives += 1

        return result

    @staticmethod
    def _infer_labels(config_path: Path) -> dict[str, Any]:
        """Infer basic labels from filename conventions."""
        name = config_path.stem.lower()
        if "poison" in name:
            return {
                "expected_rules": ["MCP-TP-001"],
                "expect_chains": True,
                "min_risk_score": 20,
            }
        if "benign" in name or "clean" in name:
            return {"expected_rules": [], "max_risk_score": 15}
        return {}
