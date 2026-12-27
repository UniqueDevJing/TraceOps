"""Keep-inspired alert normalization, fingerprinting, and topology-aware deduplication."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from ..models import AlertEvent, Incident, Severity, utc_now_iso
from ..store.db import TraceOpsStore

_SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_VALID_SEVERITIES: set[str] = set(_SEVERITY_RANK)


def compute_fingerprint(alert: AlertEvent) -> str:
    """Compute a stable deduplication fingerprint for an incoming alert."""
    if alert.fingerprint:
        return alert.fingerprint
    env = alert.labels.get("env", "prod")
    key = f"{alert.service}|{alert.alert_name}|{env}|{alert.scenario_id or ''}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def normalize_alertmanager_payload(payload: dict[str, Any]) -> list[AlertEvent]:
    """Convert Prometheus Alertmanager webhook JSON into normalized AlertEvent records."""
    raw_alerts = payload.get("alerts")
    if not isinstance(raw_alerts, list):
        raise ValueError("Alertmanager payload must contain an 'alerts' list")

    events: list[AlertEvent] = []
    for item in raw_alerts:
        if not isinstance(item, dict):
            continue
        labels = item.get("labels") or {}
        annotations = item.get("annotations") or {}
        raw_sev = str(labels.get("severity", "high")).lower()
        severity: Severity = raw_sev if raw_sev in _VALID_SEVERITIES else "high"  # type: ignore[assignment]
        events.append(
            AlertEvent(
                alert_id=f"alt-{uuid.uuid4().hex[:10]}",
                source="alertmanager",
                service=str(labels.get("service") or labels.get("job") or "unknown"),
                alert_name=str(labels.get("alertname") or "Alert"),
                severity=severity,
                summary=str(
                    annotations.get("summary")
                    or annotations.get("description")
                    or labels.get("alertname")
                    or "Alertmanager alert"
                ),
                fingerprint=item.get("fingerprint"),
                timestamp=str(item.get("startsAt") or utc_now_iso()),
                labels={str(k): str(v) for k, v in labels.items()},
            )
        )
    return events


def _within_window(prev_iso: str, window_seconds: int) -> bool:
    try:
        prev = datetime.fromisoformat(prev_iso.replace("Z", "+00:00"))
        now = datetime.now(UTC)
        return abs((now - prev).total_seconds()) <= window_seconds
    except ValueError:
        return False


def _are_topologically_neighbors(
    svc_a: str,
    svc_b: str,
    topology_edges: list[tuple[str, str]],
) -> bool:
    """Return True if two services share a direct caller/callee edge."""
    if svc_a == svc_b:
        return True
    return any(
        (caller == svc_a and callee == svc_b) or (caller == svc_b and callee == svc_a)
        for caller, callee in topology_edges
    )


def _merge_into_incident(
    store: TraceOpsStore,
    existing: Incident,
    alert: AlertEvent,
    *,
    reason: str,
) -> tuple[Incident, bool]:
    existing.alerts.append(alert)
    existing.alert_count = len(existing.alerts)
    if _SEVERITY_RANK.get(alert.severity, 0) > _SEVERITY_RANK.get(existing.severity, 0):
        existing.severity = alert.severity
    existing.updated_at = utc_now_iso()
    store.save_incident(existing)
    store.record_audit(
        existing.incident_id,
        "alert_deduplicated",
        alert.source,
        f"Merged alert {alert.alert_id} ({alert.alert_name}) via {reason}; "
        f"count={existing.alert_count}",
    )
    return existing, True


def ingest_alert(
    store: TraceOpsStore,
    alert: AlertEvent,
    *,
    dedup_window_seconds: int = 900,
    topology_edges: list[tuple[str, str]] | None = None,
) -> tuple[Incident, bool]:
    """Correlate an alert into an active Incident or open a new one.

    Supports both fingerprint sliding-window deduplication and optional Keep-inspired
    topology-aware correlation when ``topology_edges`` is supplied.
    """
    fp = compute_fingerprint(alert)
    alert = alert.model_copy(update={"fingerprint": fp})

    existing = store.find_active_by_fingerprint(fp)
    if existing is not None and _within_window(existing.updated_at, dedup_window_seconds):
        return _merge_into_incident(store, existing, alert, reason="fingerprint")

    if topology_edges:
        for candidate in store.list_incidents(limit=50):
            if candidate.status in {"resolved", "rejected"}:
                continue
            if not _within_window(candidate.updated_at, dedup_window_seconds):
                continue
            if _are_topologically_neighbors(candidate.service, alert.service, topology_edges):
                return _merge_into_incident(store, candidate, alert, reason="topology")

    now = utc_now_iso()
    incident = Incident(
        incident_id=f"inc-{uuid.uuid4().hex[:10]}",
        fingerprint=fp,
        service=alert.service,
        title=f"[{alert.service}] {alert.alert_name}",
        severity=alert.severity,
        status="open",
        alert_count=1,
        alerts=[alert],
        scenario_id=alert.scenario_id,
        created_at=now,
        updated_at=now,
    )
    store.save_incident(incident)
    store.record_audit(
        incident.incident_id,
        "incident_opened",
        alert.source,
        f"Opened from alert {alert.alert_id}: {alert.summary}",
    )
    return incident, False
