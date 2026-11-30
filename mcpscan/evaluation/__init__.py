"""Evaluation harness: measure detector precision, recall, and F1.

Provides a structured way to evaluate the scanner against a labeled corpus of MCP
configurations. Each example in the corpus has expected findings that serve as ground truth.
"""

from __future__ import annotations

from mcpscan.evaluation.harness import EvaluationHarness, EvaluationResult

__all__ = ["EvaluationHarness", "EvaluationResult"]
