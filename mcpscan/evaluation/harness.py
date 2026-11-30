"""Evaluation harness for measuring scanner accuracy.

Runs the scanner against a labeled corpus where each example declares the expected
rule_ids that should fire. Computes per-rule and aggregate precision, recall, and F1.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcpscan.config import Settings
from mcpscan.scanner import Scanner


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

    @property
    def macro_precision(self) -> float:
        scores = [m.precision for m in self.per_rule.values() if m.true_positives + m.false_positives > 0]
        return sum(scores) / len(scores) if scores else 0.0

    @property
    def macro_recall(self) -> float:
        scores = [m.recall for m in self.per_rule.values() if m.true_positives + m.false_negatives > 0]
        return sum(scores) / len(scores) if scores else 0.0

    @property
    def macro_f1(self) -> float:
        p, r = self.macro_precision, self.macro_recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "corpus_size": self.corpus_size,
            "macro_precision": round(self.macro_precision, 4),
            "macro_recall": round(self.macro_recall, 4),
            "macro_f1": round(self.macro_f1, 4),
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


class EvaluationHarness:
    """Run the scanner against a labeled corpus and compute metrics."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or Settings()

    def load_corpus(self, corpus_dir: Path) -> list[CorpusEntry]:
        """Load evaluation corpus from a directory.

        Each .mcp.json file can have a companion .labels.json with ground truth:
        {
            "expected_rules": ["MCP-TP-001", "MCP-SCOPE-001"],
            "expect_chains": true,
            "min_risk_score": 30
        }

        If no labels file exists, the file is treated as benign (no expected rules).
        """
        entries: list[CorpusEntry] = []
        for config_path in sorted(corpus_dir.glob("*.mcp.json")):
            labels_path = config_path.with_suffix("").with_suffix(".labels.json")

            if labels_path.is_file():
                try:
                    labels = json.loads(labels_path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    labels = {}
            else:
                # Infer labels from filename convention
                labels = self._infer_labels(config_path)

            entries.append(
                CorpusEntry(
                    name=config_path.stem,
                    config_path=config_path,
                    expected_rule_ids=set(labels.get("expected_rules", [])),
                    expect_chains=labels.get("expect_chains", False),
                    min_risk_score=labels.get("min_risk_score", 0),
                    max_risk_score=labels.get("max_risk_score", 100),
                )
            )
        return entries

    def evaluate(self, corpus_dir: Path) -> EvaluationResult:
        """Run evaluation against all corpus entries."""
        entries = self.load_corpus(corpus_dir)
        result = EvaluationResult(corpus_size=len(entries))

        scanner = Scanner(settings=self._settings)

        for entry in entries:
            scan_result = scanner.scan_targets([entry.config_path])
            detected_rules = {f.rule_id for f in scan_result.all_findings()}

            # Calculate per-example metrics
            tp = detected_rules & entry.expected_rule_ids
            fp = detected_rules - entry.expected_rule_ids
            fn = entry.expected_rule_ids - detected_rules

            example_result: dict[str, Any] = {
                "name": entry.name,
                "expected": sorted(entry.expected_rule_ids),
                "detected": sorted(detected_rules),
                "true_positives": sorted(tp),
                "false_positives": sorted(fp),
                "false_negatives": sorted(fn),
                "risk_score": scan_result.risk_score,
                "chains_found": len(scan_result.chains),
                "chains_expected": entry.expect_chains,
            }

            # Check risk score bounds
            if scan_result.risk_score < entry.min_risk_score:
                example_result["risk_score_warning"] = (
                    f"Below expected minimum ({entry.min_risk_score})"
                )
            if scan_result.risk_score > entry.max_risk_score:
                example_result["risk_score_warning"] = (
                    f"Above expected maximum ({entry.max_risk_score})"
                )

            result.per_example.append(example_result)

            # Update per-rule metrics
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
        """Infer basic labels from filename conventions.

        Files named *poisoned* are expected to trigger tool-poisoning rules.
        Files named *benign* are expected to be clean.
        """
        name = config_path.stem.lower()
        if "poison" in name:
            return {
                "expected_rules": ["MCP-TP-001"],
                "expect_chains": True,
                "min_risk_score": 20,
            }
        elif "benign" in name or "clean" in name:
            return {"expected_rules": [], "max_risk_score": 15}
        return {}
