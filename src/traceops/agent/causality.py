"""OpenRCA 2.0 (PAVE)-inspired causal propagation path verifier.

Prevents 'guilty by association' failures where an agent blames the loud alerting
gateway instead of the earlier upstream dependency failure. Supports unified
ERROR/WARN extraction, stale-noise windowing, and NTP clock-skew tolerance.
"""

from __future__ import annotations

from collections import deque
from datetime import UTC, datetime
from typing import Any

from ..models import CausalLink, EvidenceRef


def parse_iso_ts(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def compute_dependency_depths(edges: list[tuple[str, str]]) -> dict[str, int]:
    """Compute caller->callee depth (higher value means deeper downstream dependency)."""
    callers: dict[str, list[str]] = {}
    all_nodes: set[str] = set()
    in_degree: dict[str, int] = {}
    for caller, callee in edges:
        callers.setdefault(caller, []).append(callee)
        all_nodes.add(caller)
        all_nodes.add(callee)
        in_degree.setdefault(caller, 0)
        in_degree[callee] = in_degree.get(callee, 0) + 1

    depth: dict[str, int] = {node: 0 for node in all_nodes}
    queue = deque(node for node in all_nodes if in_degree.get(node, 0) == 0)
    visited = 0
    while queue and visited < len(all_nodes) * 2:
        cur = queue.popleft()
        visited += 1
        for nxt in callers.get(cur, []):
            if depth[cur] + 1 > depth[nxt]:
                depth[nxt] = depth[cur] + 1
            in_degree[nxt] -= 1
            if in_degree[nxt] <= 0:
                queue.append(nxt)
    return depth


def extract_first_seen(
    *,
    metrics: list[dict[str, Any]],
    logs: list[dict[str, Any]],
    levels: frozenset[str] = frozenset({"ERROR"}),
    reference_ts: str | None = None,
    max_lookback_seconds: float | None = 1800.0,
) -> dict[str, str]:
    """Collect earliest anomaly timestamp per service with consistent severity & noise window."""
    ref_dt = parse_iso_ts(reference_ts)

    def _within_lookback(ts_str: str) -> bool:
        if ref_dt is None or max_lookback_seconds is None:
            return True
        dt = parse_iso_ts(ts_str)
        if dt is None:
            return True
        delta = (ref_dt - dt).total_seconds()
        # Ignore stale noise far older than the alert window.
        return delta <= max_lookback_seconds

    first_seen: dict[str, str] = {}

    def _record(service: str, ts_str: str) -> None:
        if not service or not ts_str or not _within_lookback(ts_str):
            return
        prev = first_seen.get(service)
        if prev is None:
            first_seen[service] = ts_str
            return
        dt_new = parse_iso_ts(ts_str)
        dt_prev = parse_iso_ts(prev)
        if dt_new is not None and dt_prev is not None:
            if dt_new < dt_prev:
                first_seen[service] = ts_str
        elif ts_str < prev:
            first_seen[service] = ts_str

    for m in metrics:
        if m.get("anomaly"):
            _record(str(m.get("service") or ""), str(m.get("first_anomaly_ts") or ""))

    for log in logs:
        if str(log.get("level") or "").upper() in levels:
            _record(str(log.get("service") or ""), str(log.get("ts") or ""))

    return first_seen


def _build_reverse_adj(edges: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Build callee -> callers adjacency map representing fault propagation direction."""
    rev: dict[str, list[str]] = {}
    for caller, callee in edges:
        rev.setdefault(callee, []).append(caller)
    return rev


def _has_propagation_path(
    edges: list[tuple[str, str]],
    source_service: str,
    target_service: str,
) -> bool:
    """Return True if a failure in ``source_service`` can propagate up to ``target_service``."""
    if source_service == target_service:
        return True
    rev = _build_reverse_adj(edges)
    seen = {source_service}
    queue = deque([source_service])
    while queue:
        cur = queue.popleft()
        for nxt in rev.get(cur, []):
            if nxt == target_service:
                return True
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return False


def _is_time_ordered(
    t_src: str,
    t_dst: str,
    *,
    skew_tolerance_seconds: float,
) -> bool:
    if not t_src or not t_dst:
        return False
    dt_src = parse_iso_ts(t_src)
    dt_dst = parse_iso_ts(t_dst)
    if dt_src is not None and dt_dst is not None:
        return (dt_src - dt_dst).total_seconds() <= skew_tolerance_seconds
    return t_src <= t_dst


def verify_causal_chain(
    *,
    root_service: str,
    alert_service: str,
    metrics: list[dict[str, Any]],
    logs: list[dict[str, Any]],
    topology_edges: list[tuple[str, str]],
    evidence: list[EvidenceRef],
    levels: frozenset[str] = frozenset({"ERROR"}),
    reference_ts: str | None = None,
    max_lookback_seconds: float | None = 1800.0,
    skew_tolerance_seconds: float = 5.0,
) -> tuple[bool, list[CausalLink]]:
    """Verify time ordering (with NTP skew tolerance) and topology reachability."""
    first_seen = extract_first_seen(
        metrics=metrics,
        logs=logs,
        levels=levels,
        reference_ts=reference_ts,
        max_lookback_seconds=max_lookback_seconds,
    )

    if root_service == alert_service:
        ts = first_seen.get(root_service, "")
        ev_ids = [e.evidence_id for e in evidence if e.service == root_service][:3]
        return bool(ev_ids), [
            CausalLink(
                source_service=root_service,
                target_service=alert_service,
                source_first_seen=ts,
                target_first_seen=ts,
                time_ordered=True,
                topology_connected=True,
                evidence_ids=ev_ids,
            )
        ]

    # Build shortest propagation path (root callee -> ... -> alerting caller)
    rev = _build_reverse_adj(topology_edges)
    parent: dict[str, str | None] = {root_service: None}
    queue = deque([root_service])
    found = False
    while queue:
        cur = queue.popleft()
        if cur == alert_service:
            found = True
            break
        for nxt in rev.get(cur, []):
            if nxt not in parent:
                parent[nxt] = cur
                queue.append(nxt)

    if not found:
        return False, []

    path: list[str] = []
    node: str | None = alert_service
    while node is not None:
        path.append(node)
        node = parent[node]
    path.reverse()

    links: list[CausalLink] = []
    all_valid = True
    for src, dst in zip(path, path[1:], strict=False):
        t_src = first_seen.get(src, "")
        t_dst = first_seen.get(dst, "")
        time_ok = _is_time_ordered(t_src, t_dst, skew_tolerance_seconds=skew_tolerance_seconds)
        connected = _has_propagation_path(topology_edges, src, dst)
        if not (time_ok and connected):
            all_valid = False
        ev_ids = [e.evidence_id for e in evidence if e.service in {src, dst}][:4]
        links.append(
            CausalLink(
                source_service=src,
                target_service=dst,
                source_first_seen=t_src,
                target_first_seen=t_dst,
                time_ordered=time_ok,
                topology_connected=connected,
                evidence_ids=ev_ids,
            )
        )
    return all_valid, links
