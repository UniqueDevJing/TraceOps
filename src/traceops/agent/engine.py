"""Three-mode SRE investigation engine (auto / deterministic / llm) with HITL gating."""

from __future__ import annotations

import json
import os
import time
import uuid
from typing import Any

import httpx

from ..arena.scenarios import FaultScenario, get_scenario
from ..models import (
    ApprovalTicket,
    EvidenceRef,
    ExecutionMode,
    Hypothesis,
    Incident,
    RCAReport,
    RecommendedAction,
    RunMode,
    ToolStep,
    utc_now_iso,
)
from ..store.db import TraceOpsStore
from ..store.runbook import RunbookStore
from ..tools.budget import redact_secrets
from ..tools.mcp_tools import ReadOnlyToolbox
from .causality import verify_causal_chain


def _classify_category(
    root_service: str,
    logs: list[dict[str, Any]],
    git_diffs: list[dict[str, Any]],
) -> str:
    svc_logs = " ".join(
        str(entry.get("msg", "")).lower()
        for entry in logs
        if entry.get("service") == root_service
    )
    has_commit = any(g.get("service") == root_service for g in git_diffs)
    if "no space left" in svc_logs or "disk full" in svc_logs or "enospc" in svc_logs:
        return "disk_full"
    if "x509" in svc_logs or "certificate" in svc_logs or "tls" in svc_logs:
        return "tls_error"
    if "429" in svc_logs or "rate limit" in svc_logs or "quota exceeded" in svc_logs:
        return "rate_limited"
    if "dns" in svc_logs or "eai_again" in svc_logs or "unknownhost" in svc_logs:
        return "dns_failure"
    if "evicted_keys" in svc_logs or ("maxmemory" in svc_logs and "redis" in root_service):
        return "cache_failure"
    if "jwt" in svc_logs or "audience" in svc_logs or "config" in svc_logs:
        return "config_drift"
    if (
        "connection" in svc_logs
        or "hikari" in svc_logs
        or "pool" in svc_logs
        or "oomkilled" in svc_logs
        or "outofmemory" in svc_logs
    ):
        return "resource_exhaustion"
    if "timeout" in svc_logs:
        return "dependency_timeout"
    if has_commit and ("nullpointer" in svc_logs or "exception" in svc_logs):
        return "code_regression"
    return "service_degradation"


def _pick_root_cause_service(
    alert_service: str,
    metrics: list[dict[str, Any]],
    logs: list[dict[str, Any]],
    topology_edges: list[tuple[str, str]],
) -> tuple[str, list[Hypothesis]]:
    """Rank services by earliest anomaly timestamp and dependency depth to avoid victim blame."""
    first_seen: dict[str, str] = {}
    for m in metrics:
        ts = str(m.get("first_anomaly_ts") or "")
        if m.get("anomaly") and ts:
            svc = str(m["service"])
            if svc not in first_seen or ts < first_seen[svc]:
                first_seen[svc] = ts
    for log in logs:
        if log.get("level") == "ERROR":
            svc = str(log.get("service"))
            ts = str(log.get("ts") or "")
            if ts and (svc not in first_seen or ts < first_seen[svc]):
                first_seen[svc] = ts

    if not first_seen:
        return alert_service, [
            Hypothesis(
                id="hyp-1",
                title=f"No anomalous telemetry found; keeping alerting service {alert_service}",
                suspect_service=alert_service,
                category="unknown",
                status="inconclusive",
                confidence=0.35,
                rationale="Insufficient metric/log anomalies to isolate upstream dependency.",
            )
        ]

    ordered = sorted(first_seen.items(), key=lambda pair: pair[1])
    root_service = ordered[0][0]
    callees = {dst for _, dst in topology_edges}
    hypotheses: list[Hypothesis] = []
    for idx, (svc, ts) in enumerate(ordered, start=1):
        is_root = svc == root_service
        is_dep = svc in callees
        hypotheses.append(
            Hypothesis(
                id=f"hyp-{idx}",
                title=(
                    f"{svc} initiated fault cascade at {ts}"
                    if is_root
                    else f"{svc} exhibited downstream symptom at {ts}"
                ),
                suspect_service=svc,
                category="upstream_root" if is_root else "downstream_victim",
                status="confirmed" if is_root else "eliminated",
                confidence=0.92 if (is_root and is_dep) else (0.85 if is_root else 0.18),
                rationale=(
                    "Earliest anomaly timestamp and upstream dependency position."
                    if is_root
                    else f"Failed after {root_service} ({ordered[0][1]}); treated as victim."
                ),
            )
        )
    return root_service, hypotheses


async def _call_openai_summary(
    *,
    incident: Incident,
    root_service: str,
    category: str,
    evidence_text: str,
) -> tuple[str, int, int, float]:
    """Optional live OpenAI-compatible synthesis step when configured."""
    api_key = (
        os.environ.get("TRACEOPS_LLM_API_KEY")
        or os.environ.get("OPENAI_API_KEY")
        or ""
    )
    if not api_key:
        raise RuntimeError("No LLM API key configured (TRACEOPS_LLM_API_KEY / OPENAI_API_KEY)")

    base_url = os.environ.get("TRACEOPS_LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = os.environ.get("TRACEOPS_LLM_MODEL", "gpt-4o-mini")
    endpoint = (
        base_url if base_url.endswith("/chat/completions") else f"{base_url}/chat/completions"
    )

    payload = {
        "model": model,
        "temperature": 0.0,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a concise SRE RCA analyst. Summarize the root cause in 2 sentences "
                    "using ONLY the provided redacted evidence. Never invent causes."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Incident: {incident.title}\n"
                    f"Verified root cause: {root_service} ({category})\n"
                    f"Evidence:\n{evidence_text}"
                ),
            },
        ],
    }
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            endpoint,
            json=payload,
            headers={"Authorization": f"Bearer {api_key}"},
        )
        resp.raise_for_status()
        data = resp.json()

    choices = data.get("choices") or []
    summary = str((choices[0].get("message") or {}).get("content") or "").strip() if choices else ""
    usage = data.get("usage") or {}
    pt = int(usage.get("prompt_tokens") or 0)
    ct = int(usage.get("completion_tokens") or 0)
    cost = round((pt * 0.15 + ct * 0.60) / 1_000_000.0, 6)
    return summary, pt, ct, cost


def _build_evidence(
    metrics: list[dict[str, Any]],
    logs: list[dict[str, Any]],
    git_diffs: list[dict[str, Any]],
) -> list[EvidenceRef]:
    refs: list[EvidenceRef] = []
    idx = 1
    for m in metrics:
        if not m.get("anomaly"):
            continue
        refs.append(
            EvidenceRef(
                evidence_id=f"ev-{idx}",
                kind="metric",
                service=str(m["service"]),
                timestamp=str(m.get("first_anomaly_ts") or ""),
                location=f"metric:{m['metric']}",
                excerpt=f"{m['metric']} baseline={m['baseline']} -> current={m['current']}",
                signal_score=0.95,
            )
        )
        idx += 1
    for log in logs:
        if log.get("level") not in {"ERROR", "WARN"}:
            continue
        clean_msg, _ = redact_secrets(str(log.get("msg", "")))
        refs.append(
            EvidenceRef(
                evidence_id=f"ev-{idx}",
                kind="log",
                service=str(log["service"]),
                timestamp=str(log.get("ts") or ""),
                location=str(log.get("line") or "log"),
                excerpt=clean_msg[:220],
                signal_score=0.9 if log.get("level") == "ERROR" else 0.7,
            )
        )
        idx += 1
    for diff in git_diffs:
        refs.append(
            EvidenceRef(
                evidence_id=f"ev-{idx}",
                kind="git_diff",
                service=str(diff["service"]),
                timestamp=str(diff.get("ts") or ""),
                location=f"commit:{diff['sha']}",
                excerpt=f"{diff['title']} | {diff['diff'].splitlines()[0][:120]}",
                signal_score=0.98,
            )
        )
        idx += 1
    return refs


async def investigate_incident(
    store: TraceOpsStore,
    incident: Incident,
    *,
    mode: RunMode = "auto",
    runbooks: RunbookStore | None = None,
) -> Incident:
    """Run read-only multi-source investigation, PAVE causal verification, and queue HITL."""
    started = time.perf_counter()
    scenario: FaultScenario | None = (
        get_scenario(incident.scenario_id) if incident.scenario_id else None
    )
    if scenario is None:
        raise ValueError(
            f"Incident {incident.incident_id} has no bound Fault Arena scenario_id."
        )

    incident.status = "investigating"
    incident.updated_at = utc_now_iso()
    store.save_incident(incident)
    store.record_audit(incident.incident_id, "investigation_started", "traceops", f"mode={mode}")

    toolbox = ReadOnlyToolbox(scenario)
    steps: list[ToolStep] = []
    metrics_data, metrics_txt, s1 = toolbox.call_tool(1, "query_metrics")
    logs_data, logs_txt, s2 = toolbox.call_tool(2, "search_logs")
    _, _, s3 = toolbox.call_tool(3, "get_service_topology")
    _, _, s4 = toolbox.call_tool(4, "get_traces")
    diffs_data, diffs_txt, s5 = toolbox.call_tool(5, "get_git_diffs")
    steps.extend([s1, s2, s3, s4, s5])

    evidence = _build_evidence(metrics_data, logs_data, diffs_data)
    root_service, hypotheses = _pick_root_cause_service(
        incident.service,
        metrics_data,
        logs_data,
        scenario.topology_edges,
    )
    category = _classify_category(root_service, logs_data, diffs_data)

    # Recall similar historical incidents via Okapi BM25 from Runbook KB
    if runbooks is not None:
        query_text = f"{incident.title} {root_service} {category}"
        for rb in runbooks.search_bm25(query_text, top_k=2):
            evidence.append(
                EvidenceRef(
                    evidence_id=f"ev-rb-{rb['runbook_id']}",
                    kind="runbook",
                    service=str(rb["service"]),
                    timestamp=str(rb["created_at"]),
                    location=f"runbook:{rb['runbook_id']}",
                    excerpt=f"Prior resolution (BM25={rb['score']}): {rb['resolution']}"[:220],
                    signal_score=min(1.0, 0.75 + 0.05 * float(rb["score"])),
                )
            )
    causal_ok, causal_chain = verify_causal_chain(
        root_service=root_service,
        alert_service=incident.service,
        metrics=metrics_data,
        logs=logs_data,
        topology_edges=scenario.topology_edges,
        evidence=evidence,
    )

    for hyp in hypotheses:
        hyp.supporting_evidence_ids = [
            e.evidence_id for e in evidence if e.service == hyp.suspect_service
        ]

    det_summary = (
        f"Root cause isolated to `{root_service}` ({category}). "
        f"Verified causal propagation={'YES' if causal_ok else 'NO'} "
        f"across {len(causal_chain)} hop(s) to alerting service `{incident.service}`. "
        f"Runbook: {scenario.runbook_hint}"
    )

    execution_mode: ExecutionMode = "deterministic"
    fallback_reason: str | None = None
    summary = det_summary
    prompt_tokens = 0
    completion_tokens = 0
    cost_usd = 0.0

    if mode in ("auto", "llm"):
        ev_bundle = json.dumps(
            {
                "metrics": metrics_txt[:600],
                "logs": logs_txt[:800],
                "git_diffs": diffs_txt[:500],
            },
            ensure_ascii=False,
        )
        try:
            llm_summary, prompt_tokens, completion_tokens, cost_usd = await _call_openai_summary(
                incident=incident,
                root_service=root_service,
                category=category,
                evidence_text=ev_bundle,
            )
            if llm_summary:
                summary = llm_summary
                execution_mode = "llm"
            else:
                raise RuntimeError("LLM returned empty summary")
        except Exception as exc:
            if mode == "llm":
                raise
            execution_mode = "deterministic_fallback"
            fallback_reason = str(exc)

    confidence = 0.91 if (causal_ok and evidence) else (0.68 if evidence else 0.35)
    action = RecommendedAction(
        action_id=f"act-{uuid.uuid4().hex[:8]}",
        action_type=scenario.remediation["action_type"],  # type: ignore[arg-type]
        title=scenario.remediation["title"],
        risk_level=scenario.remediation["risk_level"],  # type: ignore[arg-type]
        command_preview=scenario.remediation["command_preview"],
        reason=scenario.remediation["reason"],
    )
    ticket = ApprovalTicket(
        ticket_id=f"hitl-{uuid.uuid4().hex[:8]}",
        incident_id=incident.incident_id,
        action=action,
        status="pending",
    )
    duration_ms = round((time.perf_counter() - started) * 1000.0, 2)

    report = RCAReport(
        incident_id=incident.incident_id,
        execution_mode=execution_mode,
        fallback_reason=fallback_reason,
        root_cause_service=root_service,
        root_cause_category=category,
        summary=summary,
        confidence=confidence,
        causality_verified=causal_ok,
        causal_chain=causal_chain,
        hypotheses=hypotheses,
        evidence=evidence,
        steps=steps,
        recommended_actions=[action],
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        estimated_cost_usd=cost_usd,
        duration_ms=duration_ms,
    )

    incident.report = report
    incident.approval_tickets = [ticket]
    incident.status = "pending_approval"
    incident.updated_at = utc_now_iso()
    store.save_incident(incident)
    store.record_audit(
        incident.incident_id,
        "rca_completed",
        "traceops",
        (
            f"mode={execution_mode} root={root_service} category={category} "
            f"causal_verified={causal_ok} ticket={ticket.ticket_id}"
        ),
    )
    return incident


def decide_approval(
    store: TraceOpsStore,
    incident_id: str,
    ticket_id: str,
    *,
    decision: str,
    actor: str = "oncall-engineer",
    comment: str = "",
    runbooks: RunbookStore | None = None,
) -> Incident:
    """Apply a one-time HITL decision (approved/rejected) to an incident ticket."""
    if decision not in {"approved", "rejected"}:
        raise ValueError("decision must be 'approved' or 'rejected'")
    incident = store.get_incident(incident_id)
    if incident is None:
        raise KeyError(f"Incident not found: {incident_id}")

    ticket = next((t for t in incident.approval_tickets if t.ticket_id == ticket_id), None)
    if ticket is None:
        raise KeyError(f"Approval ticket not found: {ticket_id}")
    if ticket.status != "pending":
        raise ValueError(f"Approval ticket already decided: {ticket.status}")

    ticket.status = decision  # type: ignore[assignment]
    ticket.decided_at = utc_now_iso()
    ticket.decided_by = actor
    ticket.comment = comment
    incident.status = "resolved" if decision == "approved" else "rejected"
    incident.updated_at = utc_now_iso()
    store.save_incident(incident)
    if decision == "approved" and runbooks is not None:
        rb = runbooks.record_from_incident(incident)
        if rb is not None:
            store.record_audit(
                incident_id,
                "runbook_recorded",
                "traceops",
                f"Saved reusable runbook {rb['runbook_id']} for {rb['service']} ({rb['category']})",
            )
    store.record_audit(
        incident_id,
        f"approval_{decision}",
        actor,
        f"ticket={ticket_id} action={ticket.action.title} comment={comment}".strip(),
    )
    return incident
