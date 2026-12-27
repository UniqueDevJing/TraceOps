"""M2.5 tests: TelemetryProvider decoupling, async webhook + SSE, PAVE skew/noise, grounding."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from traceops.agent.causality import extract_first_seen, verify_causal_chain
from traceops.agent.engine import investigate_incident, verify_evidence_citations
from traceops.agent.events import InvestigationEventBus
from traceops.api.app import app, reset_store
from traceops.ingest.correlator import ingest_alert, normalize_alertmanager_payload
from traceops.models import EvidenceRef
from traceops.providers.live import LiveTelemetryProvider
from traceops.store.db import TraceOpsStore


def test_webhook_triggers_live_investigation_without_scenario_id(tmp_path: Path) -> None:
    reset_store(tmp_path / "m25_webhook.db")
    client = TestClient(app)

    payload = {
        "alerts": [
            {
                "labels": {
                    "alertname": "HighLatency",
                    "service": "checkout-api",
                    "severity": "critical",
                    "env": "prod",
                },
                "annotations": {"summary": "p99 latency crossed 2.5s"},
                "startsAt": "2026-12-27T08:00:00Z",
            }
        ]
    }
    resp = client.post("/webhooks/alertmanager", json=payload)
    assert resp.status_code == 202
    body = resp.json()
    assert body["received"] == 1
    item = body["incidents"][0]
    assert item["queued"] is True
    inc_id = item["incident_id"]

    # TestClient runs BackgroundTasks before returning, so incident is already investigated.
    inc = client.get(f"/incidents/{inc_id}").json()
    assert inc["status"] == "pending_approval"
    assert inc["report"] is not None
    assert inc["report"]["root_cause_service"] == "checkout-api"
    assert inc["report"]["citations_grounded"] is True

    # SSE stream replays full lifecycle cleanly and terminates after rca_completed.
    with client.stream("GET", f"/incidents/{inc_id}/stream") as stream:
        assert stream.status_code == 200
        raw_sse = "".join(stream.iter_text())
    assert "event: queued" in raw_sse
    assert "event: investigation_started" in raw_sse
    assert "event: tool_step" in raw_sse
    assert "event: rca_completed" in raw_sse


def test_pave_unifies_error_level_and_filters_stale_noise() -> None:
    metrics = [
        {
            "service": "api-gateway",
            "metric": "http_5xx_rate_pct",
            "baseline": 0.2,
            "current": 15.0,
            "first_anomaly_ts": "2026-12-27T08:01:00Z",
            "anomaly": True,
        },
        {
            "service": "order-service",
            "metric": "http_5xx_rate_pct",
            "baseline": 0.1,
            "current": 18.0,
            "first_anomaly_ts": "2026-12-27T08:00:10Z",
            "anomaly": True,
        },
    ]
    logs = [
        # Stale cron noise 2 hours before the alert — must be ignored.
        {
            "service": "api-gateway",
            "level": "ERROR",
            "ts": "2026-12-27T06:00:00Z",
            "msg": "stale log rotation error",
        },
        # WARN on api-gateway earlier than order-service ERROR — must not flip causality.
        {
            "service": "api-gateway",
            "level": "WARN",
            "ts": "2026-12-27T07:59:50Z",
            "msg": "slow upstream retry",
        },
    ]
    first_seen = extract_first_seen(
        metrics=metrics,
        logs=logs,
        levels=frozenset({"ERROR"}),
        reference_ts="2026-12-27T08:02:00Z",
        max_lookback_seconds=1800.0,
    )
    assert first_seen["api-gateway"] == "2026-12-27T08:01:00Z"
    assert first_seen["order-service"] == "2026-12-27T08:00:10Z"

    ev = [
        EvidenceRef(
            evidence_id="ev-1",
            kind="metric",
            service="order-service",
            timestamp="2026-12-27T08:00:10Z",
            location="metric:http_5xx_rate_pct",
            excerpt="5xx spike",
        )
    ]
    ok, links = verify_causal_chain(
        root_service="order-service",
        alert_service="api-gateway",
        metrics=metrics,
        logs=logs,
        topology_edges=[("api-gateway", "order-service")],
        evidence=ev,
        reference_ts="2026-12-27T08:02:00Z",
    )
    assert ok is True
    assert len(links) == 1
    assert links[0].time_ordered is True


@pytest.mark.asyncio
async def test_clock_skew_tie_breaks_by_dependency_depth(tmp_path: Path) -> None:
    store = TraceOpsStore(tmp_path / "skew.db")
    bus = InvestigationEventBus()
    try:
        alert = normalize_alertmanager_payload(
            {
                "alerts": [
                    {
                        "labels": {"alertname": "High5xx", "service": "api-gateway"},
                        "annotations": {"summary": "gateway errors"},
                        "startsAt": "2026-12-27T08:01:00Z",
                    }
                ]
            }
        )[0]
        inc, _ = ingest_alert(store, alert)
        # Simulated NTP drift: api-gateway timestamp appears 2s earlier than db-service.
        provider = LiveTelemetryProvider(
            inc,
            topology_edges=[("api-gateway", "order-service"), ("order-service", "db-service")],
            extra_metrics=[
                {
                    "service": "api-gateway",
                    "metric": "http_5xx",
                    "baseline": 0.1,
                    "current": 12.0,
                    "first_anomaly_ts": "2026-12-27T08:00:00Z",
                    "anomaly": True,
                },
                {
                    "service": "order-service",
                    "metric": "http_5xx",
                    "baseline": 0.1,
                    "current": 15.0,
                    "first_anomaly_ts": "2026-12-27T08:00:01Z",
                    "anomaly": True,
                },
                {
                    "service": "db-service",
                    "metric": "pool_wait_ms",
                    "baseline": 10.0,
                    "current": 4500.0,
                    "first_anomaly_ts": "2026-12-27T08:00:02Z",
                    "anomaly": True,
                },
            ],
            extra_logs=[],
        )
        done = await investigate_incident(
            store,
            inc,
            mode="deterministic",
            provider=provider,
            event_bus=bus,
            skew_tolerance_seconds=5.0,
        )
        rep = done.report
        assert rep is not None
        assert rep.root_cause_service == "db-service"
        assert set(rep.suspected_roots) == {"api-gateway", "order-service", "db-service"}
        assert rep.causality_verified is True
        assert len(rep.causal_chain) == 2
        assert any(e["event"] == "rca_completed" for e in bus.get_history(inc.incident_id))
    finally:
        store.close()


def test_citation_grounding_detects_hallucinated_evidence_id() -> None:
    evidence = [
        EvidenceRef(
            evidence_id="ev-1",
            kind="log",
            service="order-service",
            timestamp="2026-12-27T08:00:00Z",
            location="app.log:12",
            excerpt="NPE",
        )
    ]
    assert verify_evidence_citations("Root cause supported by ev-1.", evidence) is True
    assert verify_evidence_citations("Root cause supported by ev-999.", evidence) is False
