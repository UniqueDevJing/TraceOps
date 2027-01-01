"""Regression tests for QA P0 fixes: grounding, diff redaction, MCP policy, event bus."""

from __future__ import annotations

from traceops.agent.engine import _build_evidence, verify_evidence_citations
from traceops.agent.events import InvestigationEventBus
from traceops.models import EvidenceRef
from traceops.tools.mcp_client import ReadOnlyPolicy


def test_verify_evidence_citations_rejects_empty_when_evidence_exists() -> None:
    ev = [
        EvidenceRef(
            evidence_id="ev-1",
            kind="metric",
            service="order-service",
            timestamp="2026-12-27T08:00:00Z",
            location="metric:http_5xx",
            excerpt="5xx spike",
        )
    ]
    assert verify_evidence_citations("Root cause without any citation.", ev) is False
    assert verify_evidence_citations("Root cause citing ev-1.", ev) is True
    assert verify_evidence_citations("Hallucinated citation ev-999.", ev) is False
    assert verify_evidence_citations("No evidence collected.", []) is True


def test_build_evidence_redacts_secrets_in_git_diffs() -> None:
    refs = _build_evidence(
        metrics=[],
        logs=[],
        git_diffs=[
            {
                "service": "auth-service",
                "sha": "abc1234",
                "ts": "2026-12-27T08:00:00Z",
                "title": "rotate token=supersecret123456",
                "diff": "+OPENAI_API_KEY=sk-1234567890abcdef1234",
            }
        ],
    )
    assert len(refs) == 1
    assert "supersecret123456" not in refs[0].excerpt
    assert "sk-1234567890abcdef1234" not in refs[0].excerpt
    assert "[REDACTED" in refs[0].excerpt


def test_read_only_policy_blocks_extended_dangerous_verbs() -> None:
    policy = ReadOnlyPolicy()
    for bad in (
        "run_cmd",
        "sql_execute",
        "purge_cache",
        "reset_cluster",
        "send_email",
        "deploy_app",
    ):
        assert policy.is_allowed(bad) is False, f"{bad} should be blocked"
    for ok in ("query_metrics", "search_logs", "get_traces", "list_services"):
        assert policy.is_allowed(ok) is True, f"{ok} should be allowed"


def test_event_bus_bounds_history() -> None:
    bus = InvestigationEventBus(max_incidents=3)
    for i in range(5):
        bus.publish(f"inc-{i}", "queued", {"idx": i})
    assert bus.get_history("inc-0") == []
    assert bus.get_history("inc-1") == []
    assert len(bus.get_history("inc-4")) == 1
