"""Read-only telemetry provider protocol and Fault Arena implementation."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from ..arena.scenarios import FaultScenario


@runtime_checkable
class TelemetryProvider(Protocol):
    """Unified read-only interface for metrics, logs, topology, traces, and git diffs."""

    @property
    def runbook_hint(self) -> str: ...

    @property
    def remediation_proposal(self) -> dict[str, str]: ...

    def query_metrics(self, service: str | None = None) -> list[dict[str, Any]]: ...

    def search_logs(
        self,
        service: str | None = None,
        level: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def get_service_topology(self) -> list[tuple[str, str]]: ...

    def get_traces(self) -> list[dict[str, Any]]: ...

    def get_git_diffs(self, service: str | None = None) -> list[dict[str, Any]]: ...


class ArenaTelemetryProvider:
    """In-memory TelemetryProvider backed by a Fault Arena scenario."""

    def __init__(self, scenario: FaultScenario) -> None:
        self._scenario = scenario

    @property
    def runbook_hint(self) -> str:
        return self._scenario.runbook_hint

    @property
    def remediation_proposal(self) -> dict[str, str]:
        return dict(self._scenario.remediation)

    def query_metrics(self, service: str | None = None) -> list[dict[str, Any]]:
        return [
            m for m in self._scenario.metrics if not service or m.get("service") == service
        ]

    def search_logs(
        self,
        service: str | None = None,
        level: str | None = None,
    ) -> list[dict[str, Any]]:
        return [
            log
            for log in self._scenario.logs
            if (not service or log.get("service") == service)
            and (not level or log.get("level") == level)
        ]

    def get_service_topology(self) -> list[tuple[str, str]]:
        return list(self._scenario.topology_edges)

    def get_traces(self) -> list[dict[str, Any]]:
        return list(self._scenario.traces)

    def get_git_diffs(self, service: str | None = None) -> list[dict[str, Any]]:
        return [
            g for g in self._scenario.git_diffs if not service or g.get("service") == service
        ]
