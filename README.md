# TraceOps

**Event-driven AI SRE incident investigation agent** built with **Python + FastAPI**.

TraceOps ingests alerts (Prometheus Alertmanager / generic webhooks / built-in Fault Arena), deduplicates alert storms, dispatches asynchronous investigations with real-time **SSE** progress streaming, runs read-only budgeted MCP observability queries with automatic secret redaction, verifies causal propagation paths (time ordering + NTP skew tolerance + noise windowing + service topology), produces evidence-cited RCA reports, and gates every remediation behind a one-time HITL approval ticket.

## Architecture Highlights

- **Alert Correlation (`ingest/correlator.py`)**: Fingerprint-based sliding-window deduplication inspired by Keep.
- **TelemetryProvider Abstraction (`providers/`)**: Decouples the investigation engine from Fault Arena so real Alertmanager webhooks trigger live triage cleanly (`ArenaTelemetryProvider` & `LiveTelemetryProvider`).
- **Async Event Bus & SSE Streaming (`agent/events.py`, `GET /incidents/{id}/stream`)**: Non-blocking `202 Accepted` webhook triage with full event replay and live waterfall updates.
- **Real Read-Only Adapters (`adapters/`)**: Local Git / GitHub commit diff reader, Drain-style log template clustering & sampling, and Z-score/baseline-ratio Prometheus anomaly detection.
- **Read-Only MCP Toolset + Output Budgeting (`tools/`)**: Hard character budgets and secret/PII redaction inspired by HolmesGPT.
- **Three-Mode Runtime (`auto` / `deterministic` / `llm`)**: Deterministic rules anchor accuracy and CI tests; optional OpenAI-compatible LLM synthesizes narratives with **citation grounding verification**; fallbacks are explicitly tagged (`execution_mode=deterministic_fallback`).
- **PAVE Causal Verification (`agent/causality.py`)**: Unified `ERROR` timestamp extraction, stale-noise lookback windowing, NTP clock-skew tie-breaking by dependency depth, and directed topology reachability.
- **SQLite + Okapi BM25 Runbook KB (`store/runbook.py`)**: Approved incidents automatically promote to reusable Runbooks recalled during future investigations.
- **One-Time HITL Approval Gate + Audit Trail (`store/db.py`)**: SQLite (WAL) persistence for incidents, tickets, and immutable audit logs.
- **Fault Arena (`arena/scenarios.py`)**: 10 built-in multi-service fault scenarios (including decoy commits) with automated benchmark (`GET /eval/arena`, `traceops bench`).

## Quickstart

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests

# Run built-in Fault Arena benchmark (10 scenarios)
traceops bench

# Start FastAPI server & SRE Console UI
traceops serve --port 8000
```

## Known Limitations & Scope

- **Fault Arena (10 scenarios)** is a deterministic synthetic benchmark for regression testing; `top1_accuracy=1.0` in deterministic mode does not measure open-domain LLM generalization.
- **`LiveTelemetryProvider`** currently enriches live webhook alerts via local Git commits (`TRACEOPS_GIT_REPO`) and alert payload derivation; live HTTP clients for Prometheus/Loki/Tempo are extension points.
- **External MCP client (`tools/mcp_client.py`)** currently provides YAML config loading, read-only tool name policy filtering, and output budgeting/redaction; live stdio/SSE MCP transport execution is planned.
- **Auth defaults**: Set `TRACEOPS_WEBHOOK_SECRET` and `TRACEOPS_ADMIN_TOKEN` before exposing the service beyond localhost.

## License

MIT — see [LICENSE](LICENSE).
