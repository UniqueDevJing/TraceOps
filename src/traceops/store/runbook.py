"""SQLite-backed Runbook & Post-Mortem RAG store with lightweight BM25 scoring."""

from __future__ import annotations

import math
import re
import sqlite3
import uuid
from collections import Counter
from pathlib import Path
from threading import Lock
from typing import Any

from ..models import Incident, utc_now_iso
from .db import default_db_path

_TOKEN_RE = re.compile(r"[a-z0-9_./:-]+")

_RUNBOOK_SCHEMA = """
CREATE TABLE IF NOT EXISTS runbooks (
    runbook_id TEXT PRIMARY KEY,
    incident_id TEXT,
    service TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    symptoms TEXT NOT NULL,
    resolution TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def _tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN_RE.findall(text.lower()) if len(t) >= 2]


class RunbookStore:
    """Persists resolved incidents as reusable Runbooks and ranks matches with BM25."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._raw_path = str(db_path) if db_path is not None else str(default_db_path())
        self._lock = Lock()
        if self._raw_path != ":memory:":
            Path(self._raw_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._raw_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(_RUNBOOK_SCHEMA)
            self._conn.commit()

    def add_entry(
        self,
        *,
        service: str,
        category: str,
        title: str,
        symptoms: str,
        resolution: str,
        incident_id: str | None = None,
    ) -> dict[str, str]:
        entry = {
            "runbook_id": f"rb-{uuid.uuid4().hex[:8]}",
            "incident_id": incident_id or "",
            "service": service,
            "category": category,
            "title": title,
            "symptoms": symptoms,
            "resolution": resolution,
            "created_at": utc_now_iso(),
        }
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO runbooks (
                    runbook_id, incident_id, service, category,
                    title, symptoms, resolution, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["runbook_id"],
                    entry["incident_id"],
                    entry["service"],
                    entry["category"],
                    entry["title"],
                    entry["symptoms"],
                    entry["resolution"],
                    entry["created_at"],
                ),
            )
            self._conn.commit()
        return entry

    def record_from_incident(self, incident: Incident) -> dict[str, str] | None:
        """Promote an approved/resolved Incident with an RCAReport into the Runbook KB."""
        rep = incident.report
        if rep is None:
            return None
        ev_text = " ".join(e.excerpt for e in rep.evidence[:4])
        action_text = (
            rep.recommended_actions[0].command_preview
            if rep.recommended_actions
            else rep.summary
        )
        return self.add_entry(
            service=rep.root_cause_service,
            category=rep.root_cause_category,
            title=f"{rep.root_cause_service} · {rep.root_cause_category}",
            symptoms=f"{incident.title} {ev_text}"[:500],
            resolution=action_text[:400],
            incident_id=incident.incident_id,
        )

    def list_entries(self, limit: int = 50) -> list[dict[str, str]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM runbooks ORDER BY created_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def search_bm25(self, query: str, *, top_k: int = 3) -> list[dict[str, Any]]:
        """Retrieve Top-K relevant Runbooks using standard Okapi BM25 ranking."""
        q_tokens = _tokenize(query)
        if not q_tokens:
            return []
        docs = self.list_entries(limit=200)
        if not docs:
            return []

        tokenized = [
            _tokenize(f"{d['service']} {d['category']} {d['title']} {d['symptoms']}")
            for d in docs
        ]
        n_docs = len(docs)
        avg_len = sum(len(t) for t in tokenized) / n_docs if n_docs else 1.0
        df: Counter[str] = Counter()
        for toks in tokenized:
            for term in set(toks):
                df[term] += 1

        k1, b = 1.5, 0.75
        scored: list[dict[str, Any]] = []
        for doc, toks in zip(docs, tokenized, strict=False):
            tf = Counter(toks)
            dl = len(toks) or 1
            score = 0.0
            for term in q_tokens:
                if term not in tf:
                    continue
                idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
                freq = tf[term]
                denom = freq + k1 * (1.0 - b + b * dl / avg_len)
                score += idf * (freq * (k1 + 1.0)) / denom
            if score > 0.0:
                scored.append({**doc, "score": round(score, 4)})

        scored.sort(key=lambda item: item["score"], reverse=True)
        return scored[: max(1, top_k)]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
