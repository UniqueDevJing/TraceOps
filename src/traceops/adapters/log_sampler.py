"""Simplified Drain-style log template clustering and Top-N error sampling."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from ..tools.budget import redact_secrets

_NORMALIZE_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "<UUID>",
    ),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"), "<TS>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (re.compile(r"\b\d+(?:\.\d+)?ms\b"), "<DUR>"),
    (re.compile(r"\b\d+\b"), "<NUM>"),
]


def extract_template(line: str) -> str:
    """Normalize variable tokens (UUID, IP, timestamp, numbers) into a stable log template."""
    redacted, _ = redact_secrets(line.strip())
    tpl = redacted
    for pattern, token in _NORMALIZE_RULES:
        tpl = pattern.sub(token, tpl)
    return tpl


def cluster_logs(lines: list[str], *, top_n: int = 5) -> dict[str, Any]:
    """Cluster noisy log lines into Top-N templates with compression ratio and sample lines."""
    counts: Counter[str] = Counter()
    samples: dict[str, dict[str, Any]] = {}
    redacted_total = 0

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        clean_sample, hits = redact_secrets(stripped)
        redacted_total += hits
        tpl = extract_template(stripped)
        counts[tpl] += 1
        if tpl not in samples:
            samples[tpl] = {"first_line": idx, "sample": clean_sample[:240]}

    total_lines = sum(counts.values())
    clusters = [
        {
            "template": tpl,
            "count": cnt,
            "share": round(cnt / total_lines, 4) if total_lines else 0.0,
            "first_line": samples[tpl]["first_line"],
            "sample": samples[tpl]["sample"],
        }
        for tpl, cnt in counts.most_common(max(1, top_n))
    ]
    unique_templates = len(counts)
    compression = round(1.0 - (unique_templates / total_lines), 4) if total_lines else 0.0
    return {
        "total_lines": total_lines,
        "unique_templates": unique_templates,
        "compression_ratio": compression,
        "redacted_count": redacted_total,
        "clusters": clusters,
    }
