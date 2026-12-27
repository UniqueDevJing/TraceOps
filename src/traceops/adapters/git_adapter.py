"""Real read-only Git diff adapter supporting local git repos and GitHub REST API."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import httpx

from ..tools.budget import apply_output_budget


def read_local_git_commits(
    repo_path: str | Path,
    *,
    limit: int = 5,
    max_diff_chars: int = 1200,
) -> list[dict[str, Any]]:
    """Read recent commits and bounded diffs from a local Git repository (no shell)."""
    root = Path(repo_path).resolve()
    if not (root / ".git").exists():
        raise ValueError(f"Not a git repository: {root}")

    safe_limit = max(1, min(limit, 20))
    log_proc = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "log",
            f"-n{safe_limit}",
            "--pretty=format:%h%x1f%aI%x1f%an%x1f%s",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    commits: list[dict[str, Any]] = []
    for line in log_proc.stdout.splitlines():
        parts = line.split("\x1f", 3)
        if len(parts) != 4:
            continue
        sha, ts, author, title = parts
        show_proc = subprocess.run(
            ["git", "-C", str(root), "show", "--stat", "--patch", "--format=", sha],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        safe_diff, _, _, truncated, redacted = apply_output_budget(
            show_proc.stdout,
            max_chars=max_diff_chars,
        )
        commits.append(
            {
                "sha": sha,
                "ts": ts,
                "author": author,
                "title": title,
                "diff": safe_diff,
                "truncated": truncated,
                "redacted_count": redacted,
            }
        )
    return commits


async def fetch_github_recent_commits(
    owner: str,
    repo: str,
    *,
    limit: int = 5,
    token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[dict[str, Any]]:
    """Fetch recent commits for a GitHub repository via REST API."""
    safe_limit = max(1, min(limit, 20))
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"https://api.github.com/repos/{owner}/{repo}/commits?per_page={safe_limit}"
    async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
        resp = await client.get(url, headers=headers)
        resp.raise_for_status()
        items = resp.json()

    results: list[dict[str, Any]] = []
    for entry in items if isinstance(items, list) else []:
        commit = entry.get("commit") or {}
        author_info = commit.get("author") or {}
        message = str(commit.get("message") or "").splitlines()
        results.append(
            {
                "sha": str(entry.get("sha") or "")[:7],
                "ts": str(author_info.get("date") or ""),
                "author": str(author_info.get("name") or "unknown"),
                "title": message[0] if message else "",
                "url": str(entry.get("html_url") or ""),
            }
        )
    return results
