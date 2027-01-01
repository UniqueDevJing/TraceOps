"""FastAPI control plane for TraceOps alert ingestion, Fault Arena, RCA, and HITL."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from ..adapters.log_sampler import cluster_logs
from ..adapters.metrics_analyzer import detect_anomalies
from ..agent.engine import decide_approval, investigate_incident
from ..agent.events import InvestigationEventBus
from ..arena.scenarios import get_scenario, list_scenarios
from ..ingest.correlator import ingest_alert, normalize_alertmanager_payload
from ..models import AuditEntry, Incident, RunMode
from ..store.db import TraceOpsStore
from ..store.runbook import RunbookStore
from ..tools.mcp_tools import ReadOnlyToolbox
from .auth import validate_production_security, verify_admin_token, verify_webhook_signature


def close_stores() -> None:
    """Gracefully close process-level SQLite connections."""
    global _STORE, _RUNBOOKS
    if _STORE is not None:
        _STORE.close()
        _STORE = None
    if _RUNBOOKS is not None:
        _RUNBOOKS.close()
        _RUNBOOKS = None


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    validate_production_security()
    try:
        yield
    finally:
        close_stores()


app = FastAPI(
    title="TraceOps",
    version="0.4.0",
    lifespan=lifespan,
    description=(
        "Event-driven AI SRE incident investigation agent with alert correlation, "
        "TelemetryProvider abstraction, async SSE streaming, parallel hypothesis gathering, "
        "budgeted read-only MCP tools, PAVE causal verification, and HITL approvals."
    ),
)

_STORE: TraceOpsStore | None = None
_RUNBOOKS: RunbookStore | None = None
_EVENT_BUS: InvestigationEventBus = InvestigationEventBus()
_STATIC_INDEX = Path(__file__).resolve().parent.parent / "static" / "index.html"


def get_store() -> TraceOpsStore:
    global _STORE
    if _STORE is None:
        _STORE = TraceOpsStore()
    return _STORE


def get_runbooks() -> RunbookStore:
    global _RUNBOOKS
    if _RUNBOOKS is None:
        _RUNBOOKS = RunbookStore()
    return _RUNBOOKS


def get_event_bus() -> InvestigationEventBus:
    return _EVENT_BUS


def reset_store(db_path: str | Path | None = None) -> TraceOpsStore:
    global _STORE, _RUNBOOKS
    if _STORE is not None:
        _STORE.close()
    if _RUNBOOKS is not None:
        _RUNBOOKS.close()
    _STORE = TraceOpsStore(db_path)
    _RUNBOOKS = RunbookStore(db_path)
    _EVENT_BUS.clear()
    return _STORE


async def _run_background_investigation(
    incident_id: str,
    mode: RunMode,
) -> None:
    store = get_store()
    inc = store.get_incident(incident_id)
    if inc is None:
        return
    try:
        await investigate_incident(
            store,
            inc,
            mode=mode,
            runbooks=get_runbooks(),
            event_bus=get_event_bus(),
        )
    except Exception as exc:  # pragma: no cover - surfaced via audit & event bus
        store.record_audit(incident_id, "investigation_failed", "traceops", str(exc))


class InjectRequest(BaseModel):
    mode: RunMode = "auto"


class DecideRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    actor: str = "oncall-engineer"
    comment: str = ""


class LogAnalyzeRequest(BaseModel):
    lines: list[str]
    top_n: int = 5


class MetricAnalyzeRequest(BaseModel):
    points: list[tuple[str, float]]
    baseline_window: int = 5
    z_threshold: float = 3.0
    ratio_threshold: float = 2.0


class RunbookSearchRequest(BaseModel):
    query: str
    top_k: int = 3


@app.get("/", include_in_schema=False)
async def console_ui() -> FileResponse:
    return FileResponse(_STATIC_INDEX, media_type="text/html")


@app.get("/health")
async def health() -> dict[str, str | int]:
    return {
        "status": "ok",
        "service": "traceops",
        "version": "0.4.0",
        "incidents": get_store().count_incidents(),
    }


@app.get("/tools")
async def list_tools() -> list[dict[str, Any]]:
    return ReadOnlyToolbox.list_tools()


@app.get("/arena/scenarios")
async def arena_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "scenario_id": s.scenario_id,
            "title": s.title,
            "description": s.description,
            "alert_service": s.alert_service,
            "alert_name": s.alert_name,
            "severity": s.severity,
            "tags": s.tags,
        }
        for s in list_scenarios()
    ]


@app.post("/arena/inject/{scenario_id}", response_model=Incident)
async def inject_scenario(scenario_id: str, req: InjectRequest | None = None) -> Incident:
    scenario = get_scenario(scenario_id)
    if scenario is None:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    mode: RunMode = req.mode if req is not None else "auto"
    store = get_store()
    incident, _dedup = ingest_alert(store, scenario.to_alert())
    try:
        return await investigate_incident(
            store,
            incident,
            mode=mode,
            runbooks=get_runbooks(),
            event_bus=get_event_bus(),
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/webhooks/alertmanager")
async def alertmanager_webhook(
    request: Request,
    payload: dict[str, Any],
    response: Response,
    background_tasks: BackgroundTasks,
    investigate: bool = True,
    sync: bool = False,
    mode: RunMode = "auto",
) -> dict[str, Any]:
    await verify_webhook_signature(request)
    try:
        events = normalize_alertmanager_payload(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store = get_store()
    bus = get_event_bus()
    results = []
    any_queued = False
    for alert in events:
        inc, deduplicated = ingest_alert(store, alert)
        queued = False
        if investigate and not deduplicated:
            if sync:
                inc = await investigate_incident(
                    store,
                    inc,
                    mode=mode,
                    runbooks=get_runbooks(),
                    event_bus=bus,
                )
            else:
                bus.publish(inc.incident_id, "queued", {"mode": mode, "service": inc.service})
                background_tasks.add_task(_run_background_investigation, inc.incident_id, mode)
                queued = True
                any_queued = True
        results.append(
            {
                "incident_id": inc.incident_id,
                "service": inc.service,
                "status": inc.status,
                "alert_count": inc.alert_count,
                "deduplicated": deduplicated,
                "queued": queued,
            }
        )
    if any_queued:
        response.status_code = 202
    return {"received": len(events), "incidents": results}


@app.get("/incidents", response_model=list[Incident])
async def list_incidents(
    limit: int = Query(default=50, ge=1, le=500),
    status: str | None = None,
    service: str | None = None,
) -> list[Incident]:
    return get_store().list_incidents(limit=limit, status=status, service=service)


@app.get("/incidents/{incident_id}", response_model=Incident)
async def get_incident(incident_id: str) -> Incident:
    inc = get_store().get_incident(incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    return inc


@app.get("/incidents/{incident_id}/stream")
async def stream_incident(incident_id: str) -> StreamingResponse:
    inc = get_store().get_incident(incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    return StreamingResponse(
        get_event_bus().subscribe(incident_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/incidents/{incident_id}/audit", response_model=list[AuditEntry])
async def get_incident_audit(incident_id: str) -> list[AuditEntry]:
    return get_store().list_audit(incident_id=incident_id)


@app.post("/incidents/{incident_id}/tickets/{ticket_id}/decide", response_model=Incident)
async def decide_ticket(
    request: Request,
    incident_id: str,
    ticket_id: str,
    req: DecideRequest,
) -> Incident:
    verify_admin_token(request)
    try:
        return decide_approval(
            get_store(),
            incident_id,
            ticket_id,
            decision=req.decision,
            actor=req.actor,
            comment=req.comment,
            runbooks=get_runbooks(),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/runbooks")
async def list_runbooks(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, str]]:
    return get_runbooks().list_entries(limit=limit)


@app.post("/runbooks/search")
async def search_runbooks(req: RunbookSearchRequest) -> list[dict[str, Any]]:
    return get_runbooks().search_bm25(req.query, top_k=req.top_k)


@app.post("/analyze/logs")
async def analyze_logs(req: LogAnalyzeRequest) -> dict[str, Any]:
    return cluster_logs(req.lines, top_n=req.top_n)


@app.post("/analyze/metrics")
async def analyze_metrics(req: MetricAnalyzeRequest) -> dict[str, Any]:
    return detect_anomalies(
        req.points,
        baseline_window=req.baseline_window,
        z_threshold=req.z_threshold,
        ratio_threshold=req.ratio_threshold,
    )


@app.get("/eval/arena")
async def eval_arena(mode: RunMode = "deterministic") -> dict[str, Any]:
    """Run AIOpsLab-style benchmark across all built-in fault scenarios."""
    temp_store = TraceOpsStore(":memory:")
    try:
        rows: list[dict[str, Any]] = []
        root_hits = 0
        cat_hits = 0
        causal_hits = 0
        grounding_hits = 0
        ev_covered = 0
        total_ms = 0.0
        for scenario in list_scenarios():
            inc, _ = ingest_alert(temp_store, scenario.to_alert())
            done = await investigate_incident(temp_store, inc, mode=mode)
            rep = done.report
            assert rep is not None
            r_ok = rep.root_cause_service == scenario.expected_root_cause_service
            c_ok = rep.root_cause_category == scenario.expected_category
            p_ok = rep.causality_verified
            g_ok = rep.citations_grounded
            e_ok = len(rep.evidence) > 0
            root_hits += int(r_ok)
            cat_hits += int(c_ok)
            causal_hits += int(p_ok)
            grounding_hits += int(g_ok)
            ev_covered += int(e_ok)
            total_ms += rep.duration_ms
            rows.append(
                {
                    "scenario_id": scenario.scenario_id,
                    "expected_root": scenario.expected_root_cause_service,
                    "predicted_root": rep.root_cause_service,
                    "root_match": r_ok,
                    "expected_category": scenario.expected_category,
                    "predicted_category": rep.root_cause_category,
                    "category_match": c_ok,
                    "causality_verified": p_ok,
                    "citations_grounded": g_ok,
                    "evidence_count": len(rep.evidence),
                    "execution_mode": rep.execution_mode,
                    "duration_ms": rep.duration_ms,
                }
            )
        n = len(rows) or 1
        return {
            "total_scenarios": len(rows),
            "top1_root_accuracy": round(root_hits / n, 4),
            "category_accuracy": round(cat_hits / n, 4),
            "causal_verification_rate": round(causal_hits / n, 4),
            "citation_grounding_rate": round(grounding_hits / n, 4),
            "evidence_coverage": round(ev_covered / n, 4),
            "avg_mtti_ms": round(total_ms / n, 2),
            "details": rows,
        }
    finally:
        temp_store.close()
