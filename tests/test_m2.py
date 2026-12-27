"""M2 verification tests: real Git/Log/Metrics adapters, BM25 Runbooks, 10-scenario Arena."""

from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from traceops.adapters.git_adapter import fetch_github_recent_commits, read_local_git_commits
from traceops.adapters.log_sampler import cluster_logs
from traceops.adapters.metrics_analyzer import detect_anomalies, parse_prometheus_range
from traceops.api.app import app, reset_store
from traceops.arena.scenarios import list_scenarios
from traceops.store.runbook import RunbookStore


def test_drain_style_log_clustering_and_redaction() -> None:
    lines = [
        "2026-12-22T02:11:10Z ERROR Order 1001 failed from 10.0.0.1 token=sk-live_abcdef1234567890",
        "2026-12-22T02:11:12Z ERROR Order 1002 failed from 10.0.0.2 token=sk-live_xyzdef1234567890",
        "2026-12-22T02:11:15Z ERROR Order 1003 failed from 10.0.0.3 token=sk-live_999def1234567890",
        "2026-12-22T02:11:20Z INFO Healthcheck OK 2ms",
    ]
    res = cluster_logs(lines, top_n=2)
    assert res["total_lines"] == 4
    assert res["unique_templates"] == 2
    assert res["compression_ratio"] == pytest.approx(0.5)
    assert res["redacted_count"] >= 3
    assert res["clusters"][0]["count"] == 3
    assert "sk-live_" not in res["clusters"][0]["sample"]


def test_metrics_zscore_and_prometheus_parser() -> None:
    prom_payload = {
        "status": "success",
        "data": {
            "result": [
                {
                    "metric": {"service": "order-service"},
                    "values": [
                        ["100", "10.0"],
                        ["101", "10.2"],
                        ["102", "9.9"],
                        ["103", "10.1"],
                        ["104", "10.0"],
                        ["105", "45.0"],
                        ["106", "52.0"],
                    ],
                }
            ]
        },
    }
    points = parse_prometheus_range(prom_payload)
    res = detect_anomalies(points, baseline_window=5, z_threshold=3.0)
    assert res["anomaly"] is True
    assert res["first_anomaly_ts"] == "105"
    assert res["peak_value"] == pytest.approx(52.0)
    assert len(res["anomalies"]) == 2


def test_local_git_adapter_reads_real_commit(tmp_path: Path) -> None:
    repo = tmp_path / "mini"
    repo.mkdir()
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test User"],
        check=True,
        capture_output=True,
    )
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "feat: initial app"],
        check=True,
        capture_output=True,
    )

    commits = read_local_git_commits(repo, limit=3)
    assert len(commits) == 1
    assert commits[0]["title"] == "feat: initial app"
    assert "print('hello')" in commits[0]["diff"]


@pytest.mark.asyncio
async def test_github_recent_commits_adapter() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "sha": "abcdef123456",
                    "html_url": "https://github.com/org/repo/commit/abcdef1",
                    "commit": {
                        "message": "fix: guard null coupon\n\ndetails",
                        "author": {"name": "Alice", "date": "2026-12-22T01:00:00Z"},
                    },
                }
            ],
        )

    commits = await fetch_github_recent_commits(
        "org",
        "repo",
        limit=1,
        transport=httpx.MockTransport(handler),
    )
    assert len(commits) == 1
    assert commits[0]["sha"] == "abcdef1"
    assert commits[0]["title"] == "fix: guard null coupon"


def test_runbook_bm25_and_api_loop_with_10_scenarios(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("TRACEOPS_LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    db_file = tmp_path / "m2.db"
    reset_store(db_file)
    client = TestClient(app)

    assert len(list_scenarios()) == 10
    bench = client.get("/eval/arena").json()
    assert bench["total_scenarios"] == 10
    assert bench["top1_root_accuracy"] == pytest.approx(1.0)
    assert bench["category_accuracy"] == pytest.approx(1.0)
    assert bench["causal_verification_rate"] == pytest.approx(1.0)

    # Inject decoy commit trap scenario & approve -> should record a Runbook
    inc1 = client.post(
        "/arena/inject/decoy_commit_false_positive",
        json={"mode": "deterministic"},
    ).json()
    assert inc1["report"]["root_cause_service"] == "kafka-broker"
    assert inc1["report"]["root_cause_category"] == "disk_full"
    tid = inc1["approval_tickets"][0]["ticket_id"]
    client.post(
        f"/incidents/{inc1['incident_id']}/tickets/{tid}/decide",
        json={"decision": "approved", "actor": "oncall"},
    )

    rbs = client.get("/runbooks").json()
    assert len(rbs) == 1
    assert rbs[0]["service"] == "kafka-broker"

    # Re-injecting the same scenario should recall the saved Runbook as evidence
    inc2 = client.post(
        "/arena/inject/decoy_commit_false_positive",
        json={"mode": "deterministic"},
    ).json()
    assert any(e["kind"] == "runbook" for e in inc2["report"]["evidence"])

    # Direct BM25 search endpoint works
    hits = client.post("/runbooks/search", json={"query": "kafka disk full ENOSPC"}).json()
    assert len(hits) == 1
    assert hits[0]["score"] > 0

    # Smoke test new analyze endpoints
    log_res = client.post("/analyze/logs", json={"lines": ["ERROR timeout 100ms"]}).json()
    assert log_res["total_lines"] == 1
    met_res = client.post(
        "/analyze/metrics",
        json={"points": [["1", 10], ["2", 10], ["3", 50]], "baseline_window": 2},
    ).json()
    assert met_res["anomaly"] is True

    # Ensure standalone RunbookStore reads from same file cleanly
    rb_direct = RunbookStore(db_file)
    try:
        assert len(rb_direct.list_entries()) == 1
    finally:
        rb_direct.close()
