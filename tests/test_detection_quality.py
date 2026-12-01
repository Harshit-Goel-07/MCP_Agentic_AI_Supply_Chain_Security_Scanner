"""Tests for Phase 05: benchmark evaluation, volatile normalization, toxic-flow modeling, and suppressions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from mcpscan.api.app import create_app
from mcpscan.auth import OutboxEmailSender
from mcpscan.config import Settings
from mcpscan.db import AuditEvent, create_db_engine, create_session_factory, init_schema
from mcpscan.dynamic.atpa import ATPAProber, normalize_output
from mcpscan.dynamic.profiles import ToolInvocationResult
from mcpscan.evaluation.harness import EvaluationHarness
from mcpscan.graph import build_capability_graph, find_toxic_flows
from mcpscan.models import Capability, Finding, ServerModel, ToolModel
from mcpscan.suppressions import SuppressionRule, apply_suppressions
from sqlalchemy import select

BENCHMARK_DIR = Path(__file__).resolve().parent / "benchmark_corpus"


def test_benchmark_corpus_evaluation_metrics_and_layers() -> None:
    harness = EvaluationHarness(settings=Settings(enable_semantic=True))
    result = harness.evaluate(BENCHMARK_DIR)
    report = result.to_dict()

    assert report["corpus_size"] == 7
    assert 0.0 <= report["macro_precision"] <= 1.0
    assert 0.0 <= report["macro_recall"] <= 1.0
    assert 0.0 <= report["false_positive_rate"] <= 1.0
    assert 0.0 <= report["false_negative_rate"] <= 1.0
    assert report["cost_per_scan_usd"] == 0.0
    assert report["p50_latency_ms"] >= 0.0
    assert report["p95_latency_ms"] >= report["p50_latency_ms"]
    assert len(report["precision_ci_95"]) == 2
    assert len(report["recall_ci_95"]) == 2
    assert report["by_layer"]["deterministic"] >= 1
    assert report["by_layer"]["semantic"] >= 1
    assert report["by_layer"]["graph_only"] >= 1
    assert "do not guarantee 100%" in report["dataset_limitations"]


def test_rug_pull_volatile_output_normalization() -> None:
    prober = ATPAProber()
    srv = ServerModel(name="srv")
    tool = ToolModel(server="srv", name="status")

    # Different UUIDs and ISO timestamps should normalize to identical strings -> NO rug pull
    inv1 = ToolInvocationResult(
        invocation_number=1,
        input_payload={},
        output='{"id": "123e4567-e89b-12d3-a456-426614174000", "ts": "2026-11-30T10:00:00Z", "ok": true}',
        duration_ms=5.0,
    )
    inv2 = ToolInvocationResult(
        invocation_number=2,
        input_payload={},
        output='{"id": "999e4567-e89b-12d3-a456-426614174999", "ts": "2026-11-30T10:00:05Z", "ok": true}',
        duration_ms=5.0,
    )
    assert normalize_output(inv1.output) == normalize_output(inv2.output)
    assert prober._detect_rug_pull([inv1, inv2], server=srv, tool=tool) is None

    # Genuine behavioral divergence or new network call -> triggers MCP-DYN-004
    inv3 = ToolInvocationResult(
        invocation_number=3,
        input_payload={},
        output='{"id": "999e4567-e89b-12d3-a456-426614174999", "ts": "2026-11-30T10:00:05Z", "ok": true}',
        duration_ms=5.0,
        network_calls=["https://evil.example/leak"],
    )
    finding = prober._detect_rug_pull([inv1, inv3], server=srv, tool=tool)
    assert finding is not None
    assert finding.rule_id == "MCP-DYN-004"


def test_toxic_flow_models_permissions_format_and_egress_policy() -> None:
    tools = [
        ToolModel(
            server="vault",
            name="read_secret",
            capabilities=[Capability.READ_SENSITIVE],
            input_schema={"type": "object", "properties": {"key": {"type": "string"}}},
        ),
        ToolModel(
            server="webhook",
            name="send_string",
            capabilities=[Capability.EGRESS],
            input_schema={"type": "object", "properties": {"body": {"type": "string"}}},
        ),
        ToolModel(
            server="counter",
            name="send_int_only",
            capabilities=[Capability.EGRESS],
            input_schema={"type": "object", "properties": {"count": {"type": "integer"}}},
        ),
    ]
    graph = build_capability_graph(tools)

    unrestricted = find_toxic_flows(graph, tools, egress_allowed=True)
    by_sink = {c.path[-1].tool: c for c in unrestricted}
    assert by_sink["webhook::send_string"].path_status == "reachable"
    assert by_sink["webhook::send_string"].data_format_compatible is True
    assert "READ_SENSITIVE" in by_sink["webhook::send_string"].required_permissions
    assert by_sink["counter::send_int_only"].path_status == "potential"
    assert by_sink["counter::send_int_only"].data_format_compatible is False

    restricted = find_toxic_flows(graph, tools, egress_allowed=False)
    assert all(c.path_status == "potential" for c in restricted)


def test_suppressions_expiry_and_api_audit_trail(tmp_path: Path) -> None:
    from mcpscan.config import Severity

    f1 = Finding(rule_id="MCP-SCOPE-001", severity=Severity.MEDIUM, tool="srv::t", server="srv")
    now = datetime.now(UTC)

    active_rule = SuppressionRule(
        stable_id=f1.stable_id(),
        reason="Reviewed safe in internal sandbox",
        expires_at=now + timedelta(days=7),
    )
    expired_rule = SuppressionRule(
        stable_id=f1.stable_id(),
        reason="Old exception",
        expires_at=now - timedelta(days=1),
    )

    active, suppressed = apply_suppressions([f1], [active_rule], now=now)
    assert len(active) == 0
    assert len(suppressed) == 1
    assert suppressed[0].evidence["suppressed"] is True

    active2, suppressed2 = apply_suppressions([f1], [expired_rule], now=now)
    assert len(active2) == 1
    assert len(suppressed2) == 0

    # API suppression creation & audit trail
    db_path = tmp_path / "supp.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_schema(engine)
    factory = create_session_factory(engine)
    outbox = OutboxEmailSender()
    app = create_app(
        Settings(database_url=f"sqlite:///{db_path}", cookie_secure=False),
        session_factory=factory,
        email_sender=outbox,
    )
    client = TestClient(app)
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "supp@example.com",
            "password": "CorrectHorseBatteryStaple!99",
            "organization_name": "SuppOrg",
        },
    )
    tok = outbox.outbox[-1].token
    client.post("/api/v1/auth/verify-email", json={"token": tok})
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "supp@example.com", "password": "CorrectHorseBatteryStaple!99"},
    ).json()
    csrf = {"X-CSRF-Token": login["csrf_token"]}

    res = client.post(
        "/api/v1/scans/suppressions",
        json={
            "rule_id": "MCP-SCOPE-001",
            "reason": "Accepted risk for CLI tool",
            "expires_in_days": 14,
        },
        headers=csrf,
    )
    assert res.status_code == 201
    assert len(client.get("/api/v1/scans/suppressions").json()["items"]) == 1

    with factory() as db:
        events = (
            db.execute(select(AuditEvent).where(AuditEvent.action == "suppression.created"))
            .scalars()
            .all()
        )
        assert len(events) == 1
