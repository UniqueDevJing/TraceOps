"""Typed Pydantic v2 data contracts for alerts, evidence, causal paths, RCA reports, and HITL."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low"]
RunMode = Literal["auto", "deterministic", "llm"]
ExecutionMode = Literal["llm", "deterministic", "deterministic_fallback"]
IncidentStatus = Literal["open", "investigating", "pending_approval", "resolved", "rejected"]
EvidenceKind = Literal["log", "metric", "trace", "git_diff", "config", "runbook"]
ApprovalStatus = Literal["pending", "approved", "rejected"]


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class AlertEvent(BaseModel):
    """Normalized incoming alert event (Alertmanager, Sentry, generic webhook, or Fault Arena)."""

    alert_id: str
    source: str = "webhook"
    service: str
    alert_name: str
    severity: Severity = "high"
    summary: str
    fingerprint: str | None = None
    timestamp: str = Field(default_factory=utc_now_iso)
    labels: dict[str, str] = Field(default_factory=dict)
    scenario_id: str | None = None


class EvidenceRef(BaseModel):
    """Verifiable citation attached to a hypothesis or RCA finding."""

    evidence_id: str
    kind: EvidenceKind
    service: str
    timestamp: str
    location: str
    excerpt: str
    signal_score: float = Field(default=1.0, ge=0.0, le=1.0)


class ToolStep(BaseModel):
    """One read-only MCP tool execution recorded in the investigation waterfall."""

    step_index: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    summary: str
    raw_chars: int = 0
    returned_chars: int = 0
    truncated: bool = False
    redacted_count: int = 0
    latency_ms: float = 0.0
    health_status: Literal["ok", "empty", "truncated", "error", "schema_invalid"] = "ok"
    error: str | None = None


class CausalLink(BaseModel):
    """Directed edge in a verified fault propagation chain (OpenRCA 2.0 / PAVE inspired)."""

    source_service: str
    target_service: str
    source_first_seen: str
    target_first_seen: str
    time_ordered: bool
    topology_connected: bool
    evidence_ids: list[str] = Field(default_factory=list)


class Hypothesis(BaseModel):
    """Candidate root cause tested against collected evidence."""

    id: str
    title: str
    suspect_service: str
    category: str
    status: Literal["confirmed", "eliminated", "inconclusive"] = "inconclusive"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    rationale: str = ""


class RecommendedAction(BaseModel):
    """Controlled remediation proposal gated behind HITL approval."""

    action_id: str
    action_type: Literal["rollback_commit", "adjust_config", "draft_pr", "scale_pool", "annotate"]
    title: str
    risk_level: Literal["low", "medium", "high"] = "medium"
    command_preview: str
    reason: str


class ApprovalTicket(BaseModel):
    """One-time human-in-the-loop approval record for a remediation action."""

    ticket_id: str
    incident_id: str
    action: RecommendedAction
    status: ApprovalStatus = "pending"
    created_at: str = Field(default_factory=utc_now_iso)
    decided_at: str | None = None
    decided_by: str | None = None
    comment: str = ""


class RCAReport(BaseModel):
    """Structured, evidence-backed root cause analysis report."""

    incident_id: str
    execution_mode: ExecutionMode
    fallback_reason: str | None = None
    root_cause_service: str
    root_cause_category: str
    suspected_roots: list[str] = Field(default_factory=list)
    summary: str
    confidence: float = Field(ge=0.0, le=1.0)
    causality_verified: bool = False
    citations_grounded: bool = True
    causal_chain: list[CausalLink] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    steps: list[ToolStep] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    duration_ms: float = 0.0
    created_at: str = Field(default_factory=utc_now_iso)


class Incident(BaseModel):
    """Correlated incident aggregating one or more deduplicated alerts."""

    incident_id: str
    fingerprint: str
    service: str
    title: str
    severity: Severity
    status: IncidentStatus = "open"
    alert_count: int = 1
    alerts: list[AlertEvent] = Field(default_factory=list)
    scenario_id: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    report: RCAReport | None = None
    approval_tickets: list[ApprovalTicket] = Field(default_factory=list)


class AuditEntry(BaseModel):
    """Immutable audit log entry for every investigation and HITL action."""

    audit_id: str
    incident_id: str
    event_type: str
    actor: str
    detail: str
    created_at: str = Field(default_factory=utc_now_iso)
