"""Hypothesis-driven parallel investigation helpers and ToolHealthGuard.

Prevents the industry 'HTTP 200 Illusion' by tagging every tool call with an explicit
health status (ok / empty / truncated / error / schema_invalid) and runs read-only
observability queries concurrently within strict concurrency and timeout budgets.
"""

from __future__ import annotations

import asyncio
from typing import Any

from ..models import Incident, ToolStep
from ..tools.mcp_tools import ReadOnlyToolbox

ToolHealth = str


def guard_tool_output(raw_data: Any, step: ToolStep) -> ToolStep:
    """Validate a tool execution result and populate ``step.health_status``."""
    if step.error:
        return step.model_copy(update={"health_status": "error"})
    if not isinstance(raw_data, list):
        return step.model_copy(update={"health_status": "schema_invalid"})
    if len(raw_data) == 0:
        return step.model_copy(update={"health_status": "empty"})
    if step.truncated:
        return step.model_copy(update={"health_status": "truncated"})
    return step.model_copy(update={"health_status": "ok"})


def plan_initial_hypotheses(
    incident: Incident,
    *,
    runbook_hits: int = 0,
) -> list[dict[str, str]]:
    """Produce competing initial investigation hypotheses prior to telemetry gathering."""
    svc = incident.service
    plans = [
        {
            "id": "plan-upstream",
            "suspect_service": svc,
            "focus": f"Check whether `{svc}` is an upstream victim of a failing callee dependency.",
        },
        {
            "id": "plan-regression",
            "suspect_service": svc,
            "focus": f"Correlate recent commits/config diffs against error onset on `{svc}`.",
        },
        {
            "id": "plan-saturation",
            "suspect_service": svc,
            "focus": f"Verify resource exhaustion (pool, memory, quota, timeout) around `{svc}`.",
        },
    ]
    if runbook_hits > 0:
        plans.append(
            {
                "id": "plan-runbook",
                "suspect_service": svc,
                "focus": f"Compare symptoms against {runbook_hits} recalled historical Runbook(s).",
            }
        )
    return plans


async def gather_evidence_parallel(
    toolbox: ReadOnlyToolbox,
    tool_names: list[str],
    *,
    max_concurrency: int = 3,
    timeout_seconds: float = 10.0,
) -> dict[str, tuple[Any, str, ToolStep]]:
    """Execute read-only tools concurrently under concurrency and timeout budgets."""
    semaphore = asyncio.Semaphore(max(1, max_concurrency))

    async def _run_one(index: int, name: str) -> tuple[str, tuple[Any, str, ToolStep]]:
        async with semaphore:
            try:
                raw_data, safe_text, step = await asyncio.wait_for(
                    asyncio.to_thread(toolbox.call_tool, index, name),
                    timeout=timeout_seconds,
                )
            except TimeoutError:
                step = ToolStep(
                    step_index=index,
                    tool_name=name,
                    summary="Tool call timed out",
                    health_status="error",
                    error=f"Timed out after {timeout_seconds}s",
                )
                return name, ([], "", step)
            guarded = guard_tool_output(raw_data, step)
            return name, (raw_data, safe_text, guarded)

    tasks = [_run_one(idx, name) for idx, name in enumerate(tool_names, start=1)]
    results = await asyncio.gather(*tasks)
    return dict(results)
