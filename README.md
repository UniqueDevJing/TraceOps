# TraceOps

**Event-driven AI SRE incident investigation agent** built with **Python + FastAPI**.

TraceOps ingests alerts (Prometheus Alertmanager / generic webhooks / built-in Fault Arena), deduplicates alert storms, runs read-only budgeted MCP observability queries with automatic secret redaction, verifies causal propagation paths (time ordering + service topology), produces evidence-cited RCA reports, and gates every remediation behind a one-time HITL approval ticket.

## Architecture Highlights

- **Alert Correlation (`ingest/correlator.py`)**: Fingerprint-based sliding-window deduplication inspired by Keep.
- **Read-Only MCP Toolset + Output Budgeting (`tools/`)**: Hard character budgets and secret/PII redaction inspired by HolmesGPT.
- **Three-Mode Runtime (`auto` / `deterministic` / `llm`)**: Deterministic rules anchor accuracy and CI tests; optional OpenAI-compatible LLM (`TRACEOPS_LLM_API_KEY` / `OPENAI_API_KEY`) synthesizes narratives; fallbacks are explicitly tagged (`execution_mode=deterministic_fallback`).
- **PAVE Causal Verification (`agent/causality.py`)**: Distinguishes true upstream root causes from noisy downstream victims via timestamp ordering and directed topology reachability.
- **One-Time HITL Approval Gate + Audit Trail (`store/db.py`)**: SQLite (WAL) persistence for incidents, tickets, and immutable audit logs.
- **Fault Arena (`arena/scenarios.py`)**: 4 built-in multi-service fault scenarios (`bad_commit_npe`, `db_pool_exhaustion`, `downstream_timeout_cascade`, `env_config_drift`) with automated benchmark (`GET /eval/arena`, `traceops bench`).

## Quickstart

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests

# Run built-in Fault Arena benchmark
traceops bench

# Start FastAPI server & SRE Console UI
traceops serve --port 8000
```

## License

MIT
