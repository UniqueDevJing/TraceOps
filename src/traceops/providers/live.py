"""Live read-only telemetry provider for real Alertmanager / webhook incidents."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx

from ..adapters.git_adapter import read_local_git_commits
from ..models import Incident


def fetch_prometheus_series(
    base_url: str,
    query: str,
    *,
    service: str | None = None,
    timeout_seconds: float = 5.0,
) -> list[dict[str, Any]]:
    """Query Prometheus instant API (read-only) and return normalized metric dicts."""
    url = base_url.rstrip("/") + "/api/v1/query"
    try:
        resp = httpx.get(url, params={"query": query}, timeout=timeout_seconds)
        resp.raise_for_status()
        payload = resp.json()
    except Exception:
        return []
    results = ((payload.get("data") or {}).get("result")) or []
    items: list[dict[str, Any]] = []
    for row in results:
        metric = row.get("metric") or {}
        val = row.get("value") or []
        if len(val) < 2:
            continue
        svc = str(metric.get("service") or metric.get("job") or service or "unknown")
        if service and svc != service:
            continue
        try:
            current = float(val[1])
        except (TypeError, ValueError):
            continue
        items.append(
            {
                "service": svc,
                "metric": str(metric.get("__name__") or query),
                "current": current,
                "baseline": current,
                "anomaly": False,
                "first_anomaly_ts": "",
            }
        )
    return items


def fetch_loki_logs(
    base_url: str,
    logql: str,
    *,
    service: str | None = None,
    limit: int = 50,
    timeout_seconds: float = 5.0,
) -> list[dict[str, Any]]:
    """Query Loki ``query_range`` API (read-only) and return normalized log dicts."""
    url = base_url.rstrip("/") + "/loki/api/v1/query_range"
    try:
        resp = httpx.get(
            url,
            params={"query": logql, "limit": max(1, min(limit, 500))},
            timeout=timeout_seconds,
        )
        resp.raise_for_status()
        payload = resp.json()
    except Exception:
        return []
    streams = ((payload.get("data") or {}).get("result")) or []
    logs: list[dict[str, Any]] = []
    for stream in streams:
        labels = stream.get("stream") or {}
        svc = str(labels.get("service") or labels.get("app") or service or "unknown")
        level = str(labels.get("level") or "ERROR").upper()
        for entry in stream.get("values") or []:
            if len(entry) < 2:
                continue
            logs.append(
                {
                    "ts": str(entry[0]),
                    "service": svc,
                    "level": level,
                    "line": "loki",
                    "msg": str(entry[1]),
                }
            )
    return logs


class LiveTelemetryProvider:
    """Graceful read-only provider for real alerts without a Fault Arena scenario_id.

    Pulls recent commits from an optional local Git repository (``TRACEOPS_GIT_REPO``)
    and derives minimal log/metric observations from the correlated alerts themselves.
    Missing external backends degrade cleanly to empty collections instead of failing.
    """

    def __init__(
        self,
        incident: Incident,
        *,
        git_repo_path: str | Path | None = None,
        prometheus_url: str | None = None,
        loki_url: str | None = None,
        topology_edges: list[tuple[str, str]] | None = None,
        extra_metrics: list[dict[str, Any]] | None = None,
        extra_logs: list[dict[str, Any]] | None = None,
        extra_traces: list[dict[str, Any]] | None = None,
    ) -> None:
        self._incident = incident
        raw_repo = git_repo_path or os.environ.get("TRACEOPS_GIT_REPO", "").strip()
        self._git_repo_path = Path(raw_repo) if raw_repo else None
        self._prometheus_url = (
            prometheus_url or os.environ.get("TRACEOPS_PROMETHEUS_URL", "").strip()
        )
        self._loki_url = loki_url or os.environ.get("TRACEOPS_LOKI_URL", "").strip()
        self._topology_edges = list(topology_edges or [])
        self._extra_metrics = list(extra_metrics or [])
        self._extra_logs = list(extra_logs or [])
        self._extra_traces = list(extra_traces or [])

    @property
    def runbook_hint(self) -> str:
        return (
            "Live alert triaged without a bound Fault Arena scenario. "
            "Connect Prometheus/Loki/Tempo adapters or configure TRACEOPS_GIT_REPO "
            "for deeper telemetry enrichment."
        )

    @property
    def remediation_proposal(self) -> dict[str, str]:
        return {
            "action_type": "annotate",
            "title": f"Inspect `{self._incident.service}` and attach live runbook evidence",
            "risk_level": "low",
            "command_preview": f"# Read-only triage complete for {self._incident.incident_id}",
            "reason": (
                "No automated mutating remediation is proposed until live metrics/logs/traces "
                "confirm the exact faulty change."
            ),
        }

    def query_metrics(self, service: str | None = None) -> list[dict[str, Any]]:
        if self._extra_metrics:
            return [m for m in self._extra_metrics if not service or m.get("service") == service]
        if self._prometheus_url:
            target = service or self._incident.service
            query = f'up{{service="{target}"}}'
            return fetch_prometheus_series(self._prometheus_url, query, service=service)
        return []

    def search_logs(
        self,
        service: str | None = None,
        level: str | None = None,
    ) -> list[dict[str, Any]]:
        derived: list[dict[str, Any]] = list(self._extra_logs)
        if not derived and self._loki_url:
            target = service or self._incident.service
            derived = fetch_loki_logs(
                self._loki_url,
                f'{{service="{target}"}}',
                service=service,
            )
        if not derived:
            for alert in self._incident.alerts:
                derived.append(
                    {
                        "ts": alert.timestamp,
                        "service": alert.service,
                        "level": "ERROR" if alert.severity in {"critical", "high"} else "WARN",
                        "line": f"alert:{alert.alert_id}",
                        "msg": f"{alert.alert_name}: {alert.summary}",
                    }
                )
        return [
            log
            for log in derived
            if (not service or log.get("service") == service)
            and (not level or log.get("level") == level)
        ]

    def get_service_topology(self) -> list[tuple[str, str]]:
        return list(self._topology_edges)

    def get_traces(self) -> list[dict[str, Any]]:
        return list(self._extra_traces)

    def get_git_diffs(self, service: str | None = None) -> list[dict[str, Any]]:
        if self._git_repo_path is None or not (self._git_repo_path / ".git").exists():
            return []
        try:
            commits = read_local_git_commits(self._git_repo_path, limit=5)
        except Exception:
            return []
        target_svc = service or self._incident.service
        return [
            {
                "sha": c["sha"],
                "ts": c["ts"],
                "service": target_svc,
                "title": c["title"],
                "diff": c["diff"],
            }
            for c in commits
        ]
