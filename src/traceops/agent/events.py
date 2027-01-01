"""In-memory async event bus enabling real-time SSE streaming of investigations."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from ..models import utc_now_iso


class InvestigationEventBus:
    """Stores per-incident lifecycle events and pushes live updates to SSE subscribers."""

    def __init__(self, *, max_incidents: int = 200) -> None:
        self._max_incidents = max(1, max_incidents)
        self._history: dict[str, list[dict[str, Any]]] = {}
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}

    def publish(self, incident_id: str, event_type: str, data: dict[str, Any]) -> None:
        event = {
            "event": event_type,
            "incident_id": incident_id,
            "ts": utc_now_iso(),
            "data": data,
        }
        if incident_id not in self._history and len(self._history) >= self._max_incidents:
            oldest_key = next(iter(self._history))
            self._history.pop(oldest_key, None)
        self._history.setdefault(incident_id, []).append(event)
        for queue in list(self._subscribers.get(incident_id, [])):
            queue.put_nowait(event)

    def get_history(self, incident_id: str) -> list[dict[str, Any]]:
        return list(self._history.get(incident_id, []))

    async def subscribe(
        self,
        incident_id: str,
        *,
        stop_events: frozenset[str] = frozenset({"rca_completed", "investigation_failed"}),
        heartbeat_seconds: float = 15.0,
    ) -> AsyncIterator[str]:
        """Yield SSE-formatted chunks: replays prior events, then streams live updates."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._subscribers.setdefault(incident_id, []).append(queue)
        try:
            for past in self.get_history(incident_id):
                yield _format_sse(past)
                if past["event"] in stop_events:
                    return
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=heartbeat_seconds)
                except TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                yield _format_sse(item)
                if item["event"] in stop_events:
                    return
        finally:
            subs = self._subscribers.get(incident_id)
            if subs and queue in subs:
                subs.remove(queue)

    def clear(self) -> None:
        self._history.clear()
        self._subscribers.clear()


def _format_sse(event: dict[str, Any]) -> str:
    payload = json.dumps(event, ensure_ascii=False)
    return f"event: {event['event']}\ndata: {payload}\n\n"
