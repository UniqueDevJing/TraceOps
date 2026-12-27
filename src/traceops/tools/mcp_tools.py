"""Read-only MCP-style tool registry with HolmesGPT-inspired output budgeting and redaction."""

from __future__ import annotations

import json
import time
from typing import Any

from ..arena.scenarios import FaultScenario
from ..models import ToolStep
from ..providers.base import ArenaTelemetryProvider, TelemetryProvider
from .budget import apply_output_budget

READ_ONLY_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "query_metrics",
        "read_only": True,
        "description": "Fetch anomalous KPI metrics and first-seen timestamps across services.",
        "parameters": {"service": "optional string filter"},
    },
    {
        "name": "search_logs",
        "read_only": True,
        "description": "Search structured error/warn logs with line numbers and secret redaction.",
        "parameters": {"service": "optional string filter", "level": "ERROR|WARN|INFO"},
    },
    {
        "name": "get_service_topology",
        "read_only": True,
        "description": "Return directed service dependency edges (caller -> callee).",
        "parameters": {},
    },
    {
        "name": "get_traces",
        "read_only": True,
        "description": "Fetch distributed trace spans showing error propagation timestamps.",
        "parameters": {},
    },
    {
        "name": "get_git_diffs",
        "read_only": True,
        "description": "Inspect recent deploy commits and diffs for suspect services.",
        "parameters": {"service": "optional string filter"},
    },
]


class ReadOnlyToolbox:
    """Executes strictly read-only observability queries via a TelemetryProvider."""

    def __init__(
        self,
        source: TelemetryProvider | FaultScenario,
        *,
        max_output_chars: int = 2400,
    ) -> None:
        if isinstance(source, FaultScenario):
            self._provider: TelemetryProvider = ArenaTelemetryProvider(source)
        else:
            self._provider = source
        self._max_output_chars = max_output_chars

    @staticmethod
    def list_tools() -> list[dict[str, Any]]:
        return list(READ_ONLY_TOOL_SCHEMAS)

    def call_tool(
        self,
        step_index: int,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> tuple[Any, str, ToolStep]:
        args = arguments or {}
        started = time.perf_counter()

        if tool_name == "query_metrics":
            svc = args.get("service")
            raw_data: Any = self._provider.query_metrics(service=svc)
            anomalies = sum(1 for m in raw_data if m.get("anomaly"))
            summary = f"{len(raw_data)} metric series ({anomalies} anomalous)"
        elif tool_name == "search_logs":
            svc = args.get("service")
            lvl = args.get("level")
            raw_data = self._provider.search_logs(service=svc, level=lvl)
            summary = f"{len(raw_data)} log lines matched"
        elif tool_name == "get_service_topology":
            edges = self._provider.get_service_topology()
            raw_data = [{"caller": src, "callee": dst} for src, dst in edges]
            summary = f"{len(raw_data)} dependency edges"
        elif tool_name == "get_traces":
            raw_data = self._provider.get_traces()
            summary = f"{len(raw_data)} trace spans"
        elif tool_name == "get_git_diffs":
            svc = args.get("service")
            raw_data = self._provider.get_git_diffs(service=svc)
            summary = f"{len(raw_data)} recent commits"
        else:
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            step = ToolStep(
                step_index=step_index,
                tool_name=tool_name,
                arguments=args,
                summary="Rejected unknown/non-read-only tool",
                latency_ms=elapsed,
                error=f"Tool not permitted: {tool_name}",
            )
            return [], "", step

        serialized = json.dumps(raw_data, ensure_ascii=False, indent=2)
        safe_text, raw_chars, ret_chars, truncated, redacted_count = apply_output_budget(
            serialized,
            max_chars=self._max_output_chars,
        )
        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        step = ToolStep(
            step_index=step_index,
            tool_name=tool_name,
            arguments=args,
            summary=summary,
            raw_chars=raw_chars,
            returned_chars=ret_chars,
            truncated=truncated,
            redacted_count=redacted_count,
            latency_ms=elapsed,
        )
        return raw_data, safe_text, step
