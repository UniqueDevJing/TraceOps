"""Command-line interface for TraceOps benchmarking and serving."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

import uvicorn

from .agent.engine import investigate_incident
from .arena.scenarios import list_scenarios
from .ingest.correlator import ingest_alert
from .store.db import TraceOpsStore


def _cmd_bench(args: argparse.Namespace) -> int:
    async def _run() -> dict[str, object]:
        store = TraceOpsStore(":memory:")
        try:
            hits = 0
            causal = 0
            rows = []
            for scenario in list_scenarios():
                inc, _ = ingest_alert(store, scenario.to_alert())
                done = await investigate_incident(store, inc, mode=args.mode)
                rep = done.report
                assert rep is not None
                ok = rep.root_cause_service == scenario.expected_root_cause_service
                hits += int(ok)
                causal += int(rep.causality_verified)
                rows.append(
                    {
                        "scenario": scenario.scenario_id,
                        "expected": scenario.expected_root_cause_service,
                        "predicted": rep.root_cause_service,
                        "match": ok,
                        "causal_verified": rep.causality_verified,
                        "mode": rep.execution_mode,
                        "mtti_ms": rep.duration_ms,
                    }
                )
            total = len(rows) or 1
            return {
                "total": len(rows),
                "top1_accuracy": round(hits / total, 4),
                "causal_rate": round(causal / total, 4),
                "rows": rows,
            }
        finally:
            store.close()

    result = asyncio.run(_run())
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["top1_accuracy"] == 1.0 else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    uvicorn.run("traceops.api.app:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="traceops", description="AI SRE Incident Investigation")
    sub = parser.add_subparsers(dest="command", required=True)

    p_bench = sub.add_parser("bench", help="Run Fault Arena benchmark across all scenarios")
    p_bench.add_argument(
        "--mode",
        choices=["auto", "deterministic", "llm"],
        default="deterministic",
    )
    p_bench.set_defaults(func=_cmd_bench)

    p_serve = sub.add_parser("serve", help="Start TraceOps FastAPI server and console")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--reload", action="store_true")
    p_serve.set_defaults(func=_cmd_serve)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
