"""HolmesGPT-inspired tool output budgeting and sensitive-data redaction."""

from __future__ import annotations

import re

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sk-[A-Za-z0-9_-]{12,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._-]{16,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(password|passwd|secret|token)(\s*[=:]\s*)([^\s,;'\"]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
]


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact API keys, bearer tokens, passwords, and emails before entering LLM context."""
    total_hits = 0
    cleaned = text
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned, count = pattern.subn(replacement, cleaned)
        total_hits += count
    return cleaned, total_hits


def apply_output_budget(text: str, *, max_chars: int = 2400) -> tuple[str, int, int, bool, int]:
    """Redact secrets and enforce a hard character budget on read-only tool outputs.

    Returns ``(safe_text, raw_chars, returned_chars, truncated, redacted_count)``.
    """
    raw_chars = len(text)
    redacted, redacted_count = redact_secrets(text)
    truncated = len(redacted) > max_chars
    if truncated:
        keep_head = int(max_chars * 0.7)
        keep_tail = max(0, max_chars - keep_head - 40)
        safe = (
            redacted[:keep_head]
            + "\n... [TRUNCATED BY OUTPUT BUDGET] ...\n"
            + (redacted[-keep_tail:] if keep_tail else "")
        )
    else:
        safe = redacted
    return safe, raw_chars, len(safe), truncated, redacted_count
