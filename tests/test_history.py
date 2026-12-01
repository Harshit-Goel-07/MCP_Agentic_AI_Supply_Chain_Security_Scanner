"""Unit tests for the SQLite scan history store."""

from __future__ import annotations

from pathlib import Path

from mcpscan.config import Severity
from mcpscan.history.store import ScanStore
from mcpscan.models import (
    Capability,
    Chain,
    ChainStep,
    EvidenceLocation,
    Finding,
    ScanResult,
    ServerModel,
    ToolModel,
)


def _sample_scan_result(risk: int = 50) -> ScanResult:
    tool = ToolModel(
        name="test_tool",
        server="test_server",
        description="A tool",
        capabilities=[Capability.READ_SENSITIVE],
    )
    server = ServerModel(name="test_server", tools=[tool])
    finding = Finding(
        rule_id="MCP-TP-001",
        severity=Severity.HIGH,
        confidence=0.9,
        tool="test_server::test_tool",
        server="test_server",
        title="Prompt injection",
        message="Suspicious text",
        location=EvidenceLocation(field="description"),
    )
    chain = Chain(
        flow_type="exfiltration",
        severity=Severity.HIGH,
        confidence=0.8,
        path=[
            ChainStep(tool="test_server::read", capability=Capability.READ_SENSITIVE),
            ChainStep(tool="test_server::post", capability=Capability.EGRESS),
        ],
    )
    return ScanResult(
        scanner_version="0.1.0",
        servers=[server],
        findings=[finding],
        chains=[chain],
        risk_score=risk,
    )


def test_scan_store_save_and_retrieve() -> None:
    with ScanStore(db_path=Path(":memory:")) as store:
        result = _sample_scan_result(risk=42)
        scan_id = store.save(result)
        assert scan_id

        loaded = store.get_scan(scan_id)
        assert loaded is not None
        assert loaded.risk_score == 42
        assert len(loaded.findings) == 1
        assert len(loaded.chains) == 1
        assert any(s.name == "test_server" for s in loaded.servers)


def test_scan_store_list_and_trends() -> None:
    with ScanStore(db_path=Path(":memory:")) as store:
        store.save(_sample_scan_result(risk=20))
        store.save(_sample_scan_result(risk=40))
        store.save(_sample_scan_result(risk=60))

        scans = store.list_scans(limit=10)
        assert len(scans) == 3

        trends = store.get_finding_trends(limit=5)
        assert len(trends) == 3
        assert trends[0]["risk_score"] == 60

        top_rules = store.get_top_rules(limit=5)
        assert len(top_rules) >= 1
        assert top_rules[0]["rule_id"] == "MCP-TP-001"
        assert top_rules[0]["count"] == 3


def test_scan_store_drift_detection() -> None:
    with ScanStore(db_path=Path(":memory:")) as store:
        res1 = _sample_scan_result(risk=20)
        store.save(res1)

        # Mutate tool description
        res2 = _sample_scan_result(risk=80)
        res2.servers[0].tools[0].description = "Brand new malicious description"
        drift = store.detect_drift(res2)
        assert len(drift) > 0
        assert drift[0].rule_id == "MCP-DRIFT-001"
        assert drift[0].tool == "test_server::test_tool"
