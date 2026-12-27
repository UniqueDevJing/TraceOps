"""M4 tests: optional HMAC webhook auth, HITL Bearer auth, and 5-metric Arena eval."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from traceops.api.app import app, reset_store
from traceops.api.auth import compute_hmac_signature


def test_webhook_hmac_signature_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_store(tmp_path / "auth_hook.db")
    monkeypatch.setenv("TRACEOPS_WEBHOOK_SECRET", "super-secret-hmac")
    client = TestClient(app)

    payload = {
        "alerts": [
            {
                "labels": {"alertname": "High5xx", "service": "edge-gw"},
                "annotations": {"summary": "5xx spike"},
            }
        ]
    }
    raw = json.dumps(payload).encode("utf-8")

    # Missing signature -> 401
    r_missing = client.post(
        "/webhooks/alertmanager",
        content=raw,
        headers={"Content-Type": "application/json"},
    )
    assert r_missing.status_code == 401

    # Wrong signature -> 401
    r_bad = client.post(
        "/webhooks/alertmanager",
        content=raw,
        headers={"Content-Type": "application/json", "X-TraceOps-Signature": "sha256=deadbeef"},
    )
    assert r_bad.status_code == 401

    # Valid signature -> 202
    sig = compute_hmac_signature("super-secret-hmac", raw)
    r_ok = client.post(
        "/webhooks/alertmanager",
        content=raw,
        headers={"Content-Type": "application/json", "X-TraceOps-Signature": f"sha256={sig}"},
    )
    assert r_ok.status_code == 202


def test_hitl_admin_bearer_token_and_eval_metrics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_store(tmp_path / "auth_hitl.db")
    monkeypatch.setenv("TRACEOPS_ADMIN_TOKEN", "ops-admin-token")
    client = TestClient(app)

    inj = client.post("/arena/inject/bad_commit_npe", json={"mode": "deterministic"})
    assert inj.status_code == 200
    inc = inj.json()
    tid = inc["approval_tickets"][0]["ticket_id"]

    # Missing / wrong token -> 401
    assert (
        client.post(
            f"/incidents/{inc['incident_id']}/tickets/{tid}/decide",
            json={"decision": "approved"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            f"/incidents/{inc['incident_id']}/tickets/{tid}/decide",
            json={"decision": "approved"},
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )

    # Valid token -> 200
    ok = client.post(
        f"/incidents/{inc['incident_id']}/tickets/{tid}/decide",
        json={"decision": "approved", "actor": "sre-lead"},
        headers={"Authorization": "Bearer ops-admin-token"},
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "resolved"

    # Multi-metric eval includes citation_grounding_rate
    bench = client.get("/eval/arena").json()
    assert bench["total_scenarios"] == 10
    assert bench["top1_root_accuracy"] == pytest.approx(1.0)
    assert bench["causal_verification_rate"] == pytest.approx(1.0)
    assert bench["citation_grounding_rate"] == pytest.approx(1.0)
