"""Standard read-only MCP server configuration loader and tool safety policy."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from ..tools.budget import apply_output_budget

_MUTATING_TOKEN_RE = re.compile(
    r"(?:^|[_-])(delete|del|remove|patch|apply|exec|execute|shell|cmd|command|run|"
    r"restart|reboot|scale|drop|write|update|create|modify|kill|rollback|terminate|"
    r"put|post|mutate|sql|purge|reset|send|invoke|trigger|deploy)(?:$|[_-])",
    re.IGNORECASE,
)


class McpServerConfig(BaseModel):
    """Declarative configuration for an external read-only MCP server."""

    name: str
    transport: Literal["stdio", "sse"] = "stdio"
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    url: str | None = None
    enabled: bool = True
    read_only_only: bool = True
    timeout_seconds: float = Field(default=15.0, ge=1.0, le=120.0)
    max_output_chars: int = Field(default=2400, ge=200, le=16000)


class ReadOnlyPolicy:
    """Blocks mutating MCP tool names to preserve TraceOps' read-only safety boundary."""

    def __init__(self, extra_blocked_patterns: list[str] | None = None) -> None:
        self._extra = [re.compile(p, re.IGNORECASE) for p in (extra_blocked_patterns or [])]

    def is_allowed(self, tool_name: str) -> bool:
        name = tool_name.strip()
        if not name:
            return False
        if _MUTATING_TOKEN_RE.search(name):
            return False
        return not any(p.search(name) for p in self._extra)

    def filter_tools(
        self,
        tool_schemas: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Return ``(allowed_schemas, rejected_tool_names)``."""
        allowed: list[dict[str, Any]] = []
        rejected: list[str] = []
        for schema in tool_schemas:
            name = str(schema.get("name") or "")
            if self.is_allowed(name):
                allowed.append(schema)
            else:
                rejected.append(name)
        return allowed, rejected


def load_mcp_servers(config_path: str | Path) -> list[McpServerConfig]:
    """Load enabled MCP server declarations from a YAML file."""
    path = Path(config_path)
    if not path.exists():
        return []
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    servers = raw.get("servers") or []
    if not isinstance(servers, list):
        raise ValueError("MCP config 'servers' must be a list")
    parsed: list[McpServerConfig] = []
    for item in servers:
        cfg = McpServerConfig.model_validate(item)
        if cfg.enabled:
            parsed.append(cfg)
    return parsed


def sanitize_external_tool_output(
    raw_text: str,
    *,
    max_output_chars: int = 2400,
) -> dict[str, Any]:
    """Apply hard character budget and secret redaction to any external MCP payload."""
    safe_text, raw_chars, ret_chars, truncated, redacted_count = apply_output_budget(
        raw_text,
        max_chars=max_output_chars,
    )
    return {
        "text": safe_text,
        "raw_chars": raw_chars,
        "returned_chars": ret_chars,
        "truncated": truncated,
        "redacted_count": redacted_count,
    }
