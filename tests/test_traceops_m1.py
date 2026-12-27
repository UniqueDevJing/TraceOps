"""M1 verification tests: dedup, budgeting/redaction, PAVE causality, 3-mode engine, HITL, API."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from traceops.agent.engine import investigate_incident
from traceops.api.app import app, reset_store
from traceops.arena.scenarios import list_scenarios
from traceops.ingest.correlator import ingest_alert, normalize_alertmanager_payload
from traceops.store.db import TraceOpsStore
from traceops.tools.budget import apply_output_budget, redact_secrets


def test_secret_redaction_and_output_budget() -> None:
    raw = "user=alice@example.com token=sk-live_1234567890abcdef " + ("x" * 3000)
    cleaned, hits = redact_secrets(raw)
    assert hits >= 2
    assert "alice@example.com" not in cleaned
    assert "sk-live_1234567890abcdef" not in cleaned

    budgeted, raw_chars, ret_chars, truncated, redacted_count = apply_output_budget(
        raw,
        max_chars=400,
    )
    assert raw_chars > 3000
    assert truncated is True
    assert ret_chars <= 420
    assert redacted_count >= 2
    assert "TRUNCATED BY OUTPUT BUDGET" in budgeted


def test_alertmanager_normalization_and_dedup(tmp_path: Path) -> None:
    store = TraceOpsStore(tmp_path / "dedup.db")
    try:
        payload = {
            "alerts": [
                {
                    "labels": {
                        "alertname": "High5xx",
                        "service": "api-gateway",
                        "severity": "critical",
                        "env": "prod",
                    },
                    "annotations": {"summary": "5xx jumped to 18%"},
                }
            ]
        }
        a1 = normalize_alertmanager_payload(payload)[0]
        inc1, d1 = ingest_alert(store, a1)
        assert d1 is False
        assert inc1.alert_count == 1

        a2 = normalize_alertmanager_payload(payload)[0]
        inc2, d2 = ingest_alert(store, a2)
        assert d2 is True
        assert inc2.incident_id == inc1.incident_id
        assert inc2.alert_count == 2
    finally:
        store.close()


@pytest.mark.asyncio
async def test_all_arena_scenarios_pass_pave_and_fallback_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("TRACEOPS_LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    store = TraceOpsStore(tmp_path / "arena.db")
    try:
        for scenario in list_scenarios():
            inc, _ = ingest_alert(store, scenario.to_alert())
            done = await investigate_incident(store, inc, mode="auto")
            rep = done.report
            assert rep is not None
            assert rep.execution_mode == "deterministic_fallback"
            assert rep.fallback_reason is not None
            assert rep.root_cause_service == scenario.expected_root_cause_service
            assert rep.root_cause_category == scenario.expected_category
            assert rep.causality_verified is True
            assert len(rep.evidence) >= 1
            assert done.status == "pending_approval"
            assert len(done.approval_tickets) == 1
            # Verify secrets in logs never leak into evidence excerpts
            for ev in rep.evidence:
                assert "sk-live_secret_" not in ev.excerpt
                assert "alice@example.com" not in ev.excerpt
    finally:
        store.close()


def test_api_inject_decide_audit_and_benchmark(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("TRACEOPS_LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    reset_store(tmp_path / "api.db")
    client = TestClient(app)

    assert client.get("/health").json()["status"] == "ok"
    assert len(client.get("/tools").json()) == 5
    assert len(client.get("/arena/scenarios").json()) == 10

    inj = client.post("/arena/inject/downstream_timeout_cascade", json={"mode": "deterministic"})
    assert inj.status_code == 200
    inc = inj.json()
    assert inc["report"]["root_cause_service"] == "payment-provider"
    assert inc["report"]["causality_verified"] is True
    assert len(inc["report"]["causal_chain"]) == 3

    ticket_id = inc["approval_tickets"][0]["ticket_id"]
    decided = client.post(
        f"/incidents/{inc['incident_id']}/tickets/{ticket_id}/decide",
        json={"decision": "approved", "actor": "sre-lead", "comment": "safe to open breaker"},
    )
    assert decided.status_code == 200
    assert decided.json()["status"] == "resolved"

    # Re-deciding a one-time HITL ticket must fail with 409
    dup = client.post(
        f"/incidents/{inc['incident_id']}/tickets/{ticket_id}/decide",
        json={"decision": "rejected"},
    )
    assert dup.status_code == 409

    audit = client.get(f"/incidents/{inc['incident_id']}/audit").json()
    assert any(a["event_type"] == "approval_approved" for a in audit)

    bench = client.get("/eval/arena").json()
    assert bench["total_scenarios"] == 10
    assert bench["top1_root_accuracy"] == pytest.approx(1.0)
    assert bench["causal_verification_rate"] == pytest.approx(1.0)
    assert bench["evidence_coverage"] == pytest.approx(1.0)
