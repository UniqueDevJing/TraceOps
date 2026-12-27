"""Z-score and baseline-ratio metric anomaly detector (supports Prometheus query_range JSON)."""

from __future__ import annotations

import math
from typing import Any


def detect_anomalies(
    points: list[tuple[str, float]],
    *,
    baseline_window: int = 5,
    z_threshold: float = 3.0,
    ratio_threshold: float = 2.0,
) -> dict[str, Any]:
    """Detect sudden spikes/drops using baseline mean/std Z-score and ratio fallback."""
    if not points:
        return {
            "anomaly": False,
            "first_anomaly_ts": None,
            "baseline_mean": 0.0,
            "baseline_std": 0.0,
            "peak_value": 0.0,
            "max_z_score": 0.0,
            "anomalies": [],
        }

    bw = max(1, min(baseline_window, max(1, len(points) - 1)))
    baseline_vals = [float(v) for _, v in points[:bw]]
    mean = sum(baseline_vals) / len(baseline_vals)
    variance = sum((v - mean) ** 2 for v in baseline_vals) / len(baseline_vals)
    std = math.sqrt(variance)

    anomalies: list[dict[str, Any]] = []
    max_z = 0.0
    peak = max(float(v) for _, v in points)

    for ts, raw_v in points[bw:]:
        val = float(raw_v)
        z = (val - mean) / std if std > 1e-9 else (
            float("inf") if abs(val - mean) > 1e-9 else 0.0
        )
        ratio = (val / mean) if abs(mean) > 1e-9 else 0.0
        if math.isfinite(z):
            max_z = max(max_z, abs(z))
        is_hit = abs(z) >= z_threshold or (mean > 0 and ratio >= ratio_threshold)
        if is_hit:
            anomalies.append(
                {
                    "timestamp": ts,
                    "value": round(val, 4),
                    "z_score": round(z, 2) if math.isfinite(z) else 999.0,
                    "ratio": round(ratio, 2),
                }
            )

    return {
        "anomaly": len(anomalies) > 0,
        "first_anomaly_ts": anomalies[0]["timestamp"] if anomalies else None,
        "baseline_mean": round(mean, 4),
        "baseline_std": round(std, 4),
        "peak_value": round(peak, 4),
        "max_z_score": round(max_z, 2),
        "anomalies": anomalies,
    }


def parse_prometheus_range(payload: dict[str, Any]) -> list[tuple[str, float]]:
    """Extract the first metric series from a Prometheus /api/v1/query_range payload."""
    results = (payload.get("data") or {}).get("result") or []
    if not results:
        return []
    values = results[0].get("values") or []
    points: list[tuple[str, float]] = []
    for pair in values:
        if isinstance(pair, list | tuple) and len(pair) == 2:
            points.append((str(pair[0]), float(pair[1])))
    return points
