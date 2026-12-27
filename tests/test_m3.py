"""M3 tests: parallel hypothesis gathering, ToolHealthGuard, MCP ReadOnlyPolicy, topology dedup."""

from __future__ import annotations

from pathlib import Path

import pytest

from traceops.agent.hypothesis import gather_evidence_parallel, guard_tool_output
from traceops.arena.scenarios import get_scenario
from traceops.ingest.correlator import ingest_alert
from traceops.models import AlertEvent, ToolStep
from traceops.store.db import TraceOpsStore
from traceops.tools.mcp_client import (
    ReadOnlyPolicy,
    load_mcp_servers,
    sanitize_external_tool_output,
)
from traceops.tools.mcp_tools import ReadOnlyToolbox


def test_tool_health_guard_detects_empty_error_and_schema_invalid() -> None:
    base = ToolStep(step_index=1, tool_name="query_metrics", summary="test")
    assert guard_tool_output([{"service": "a"}], base).health_status == "ok"
    assert guard_tool_output([], base).health_status == "empty"
    assert guard_tool_output({"unexpected": True}, base).health_status == "schema_invalid"
    assert (
        guard_tool_output([{"a": 1}], base.model_copy(update={"truncated": True})).health_status
        == "truncated"
    )
    assert (
        guard_tool_output([], base.model_copy(update={"error": "boom"})).health_status == "error"
    )


@pytest.mark.asyncio
async def test_parallel_evidence_gathering_populates_health_status() -> None:
    scenario = get_scenario("bad_commit_npe")
    assert scenario is not None
    toolbox = ReadOnlyToolbox(scenario)
    gathered = await gather_evidence_parallel(
        toolbox,
        ["query_metrics", "search_logs", "get_service_topology", "get_traces", "get_git_diffs"],
        max_concurrency=3,
    )
    assert len(gathered) == 5
    for _, _, step in gathered.values():
        assert step.health_status in {"ok", "truncated"}


def test_read_only_mcp_policy_and_yaml_loader(tmp_path: Path) -> None:
    policy = ReadOnlyPolicy()
    schemas = [
        {"name": "query_prometheus"},
        {"name": "search_loki_logs"},
        {"name": "get_pod_events"},
        {"name": "delete_pod"},
        {"name": "apply_manifest"},
        {"name": "exec_shell"},
        {"name": "restart_deployment"},
    ]
    allowed, rejected = policy.filter_tools(schemas)
    assert [t["name"] for t in allowed] == [
        "query_prometheus",
        "search_loki_logs",
        "get_pod_events",
    ]
    assert set(rejected) == {
        "delete_pod",
        "apply_manifest",
        "exec_shell",
        "restart_deployment",
    }

    cfg_file = tmp_path / "mcp.yaml"
    cfg_file.write_text(
        """
servers:
  - name: prom-ro
    transport: sse
    url: http://localhost:9090/sse
    enabled: true
  - name: disabled-srv
    transport: stdio
    command: node
    enabled: false
""",
        encoding="utf-8",
    )
    servers = load_mcp_servers(cfg_file)
    assert len(servers) == 1
    assert servers[0].name == "prom-ro"

    sanitized = sanitize_external_tool_output(
        "token=sk-live_secret_1234567890abcdef " + "a" * 500,
        max_output_chars=200,
    )
    assert sanitized["truncated"] is True
    assert sanitized["redacted_count"] >= 1
    assert "sk-live_secret_" not in sanitized["text"]


def test_topology_aware_alert_correlation(tmp_path: Path) -> None:
    store = TraceOpsStore(tmp_path / "topo.db")
    try:
        edges = [("api-gateway", "order-service"), ("order-service", "postgres-orders")]
        a1 = AlertEvent(
            alert_id="a1",
            service="order-service",
            alert_name="HighErrorRate",
            severity="high",
            summary="order-service 5xx",
        )
        a2 = AlertEvent(
            alert_id="a2",
            service="api-gateway",
            alert_name="Upstream502",
            severity="critical",
            summary="gateway 502 from order-service",
        )
        inc1, d1 = ingest_alert(store, a1, topology_edges=edges)
        inc2, d2 = ingest_alert(store, a2, topology_edges=edges)
        assert d1 is False
        assert d2 is True
        assert inc2.incident_id == inc1.incident_id
        assert inc2.alert_count == 2
        assert inc2.severity == "critical"
    finally:
        store.close()
