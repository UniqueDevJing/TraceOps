"""Regression tests for QA P1 fixes: prod fail-closed guard, lifespan close, Prom/Loki HTTP."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from traceops.api.app import app, reset_store
from traceops.api.auth import validate_production_security
from traceops.models import AlertEvent, Incident
from traceops.providers.live import LiveTelemetryProvider, fetch_loki_logs, fetch_prometheus_series


def test_prod_security_guard_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRACEOPS_ENV", "prod")
    monkeypatch.delenv("TRACEOPS_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("TRACEOPS_ADMIN_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="TRACEOPS_WEBHOOK_SECRET"):
        validate_production_security()

    monkeypatch.setenv("TRACEOPS_WEBHOOK_SECRET", "wh-secret")
    monkeypatch.setenv("TRACEOPS_ADMIN_TOKEN", "adm-token")
    validate_production_security()


def test_dev_mode_allows_missing_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRACEOPS_ENV", raising=False)
    monkeypatch.delenv("TRACEOPS_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("TRACEOPS_ADMIN_TOKEN", raising=False)
    validate_production_security()


def test_lifespan_closes_stores_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRACEOPS_ENV", raising=False)
    reset_store(tmp_path / "lifespan.db")
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200


def test_fetch_prometheus_and_loki_normalize_and_degrade() -> None:
    prom_resp = MagicMock()
    prom_resp.json.return_value = {
        "data": {
            "result": [
                {
                    "metric": {"__name__": "http_5xx", "service": "api"},
                    "value": [1700000000, "12.5"],
                }
            ]
        }
    }
    prom_resp.raise_for_status.return_value = None

    loki_resp = MagicMock()
    loki_resp.json.return_value = {
        "data": {
            "result": [
                {
                    "stream": {"service": "api", "level": "error"},
                    "values": [["2027-01-01T00:00:00Z", "timeout calling billing"]],
                }
            ]
        }
    }
    loki_resp.raise_for_status.return_value = None

    with patch("traceops.providers.live.httpx.get", return_value=prom_resp):
        metrics = fetch_prometheus_series("http://prom:9090", 'up{service="api"}', service="api")
    assert len(metrics) == 1
    assert metrics[0]["current"] == 12.5

    with patch("traceops.providers.live.httpx.get", return_value=loki_resp):
        logs = fetch_loki_logs("http://loki:3100", '{service="api"}', service="api")
    assert len(logs) == 1
    assert logs[0]["level"] == "ERROR"
    assert "timeout" in logs[0]["msg"]

    inc = Incident(
        incident_id="inc-live-1",
        fingerprint="fp-live-1",
        title="High error rate",
        service="api",
        severity="critical",
        alerts=[
            AlertEvent(
                alert_id="a-1",
                alert_name="High5xx",
                service="api",
                severity="critical",
                summary="5xx spike",
                timestamp="2027-01-01T00:00:00Z",
            )
        ],
    )
    provider = LiveTelemetryProvider(inc, prometheus_url="http://prom:9090")
    with patch("traceops.providers.live.httpx.get", side_effect=RuntimeError("conn refused")):
        assert provider.query_metrics("api") == []
