"""OpenRCA 2.0 (PAVE)-inspired causal propagation path verifier.

Prevents the classic 'guilty by association' failure mode where an agent blames
the loud alerting gateway instead of the earlier upstream dependency failure.
"""

from __future__ import annotations

from collections import deque
from typing import Any

from ..models import CausalLink, EvidenceRef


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


def verify_causal_chain(
    *,
    root_service: str,
    alert_service: str,
    metrics: list[dict[str, Any]],
    logs: list[dict[str, Any]],
    topology_edges: list[tuple[str, str]],
    evidence: list[EvidenceRef],
) -> tuple[bool, list[CausalLink]]:
    """Verify time ordering and dependency reachability from root_service to alert_service."""
    first_seen: dict[str, str] = {}
    for m in metrics:
        ts = str(m.get("first_anomaly_ts") or "")
        if m.get("anomaly") and ts:
            svc = str(m["service"])
            if svc not in first_seen or ts < first_seen[svc]:
                first_seen[svc] = ts

    for log in logs:
        if log.get("level") in {"ERROR", "WARN"}:
            svc = str(log.get("service"))
            ts = str(log.get("ts") or "")
            if ts and (svc not in first_seen or ts < first_seen[svc]):
                first_seen[svc] = ts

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
        time_ok = bool(t_src and t_dst and t_src <= t_dst)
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
