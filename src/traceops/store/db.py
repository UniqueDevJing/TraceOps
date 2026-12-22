"""Thread-safe SQLite (WAL mode) persistence for incidents, HITL tickets, and audit logs."""

from __future__ import annotations

import os
import sqlite3
import uuid
from pathlib import Path
from threading import Lock

from ..models import AuditEntry, Incident, utc_now_iso

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    service TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    incident_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_fp ON incidents(fingerprint, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_logs(incident_id, created_at DESC);
"""


def default_db_path() -> Path:
    env_path = os.environ.get("TRACEOPS_DB_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parents[3] / "data" / "traceops.db"


class TraceOpsStore:
    """Thread-safe SQLite store with WAL journaling and parameterized SQL."""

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
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def save_incident(self, incident: Incident) -> None:
        payload = incident.model_dump_json()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id, fingerprint, service, severity, status,
                    alert_count, created_at, updated_at, incident_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident.incident_id,
                    incident.fingerprint,
                    incident.service,
                    incident.severity,
                    incident.status,
                    incident.alert_count,
                    incident.created_at,
                    incident.updated_at,
                    payload,
                ),
            )
            self._conn.commit()

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT incident_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        if row is None:
            return None
        return Incident.model_validate_json(row["incident_json"])

    def find_active_by_fingerprint(self, fingerprint: str) -> Incident | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT incident_json FROM incidents
                WHERE fingerprint = ? AND status NOT IN ('resolved', 'rejected')
                ORDER BY updated_at DESC LIMIT 1
                """,
                (fingerprint,),
            ).fetchone()
        if row is None:
            return None
        return Incident.model_validate_json(row["incident_json"])

    def list_incidents(
        self,
        *,
        limit: int = 50,
        status: str | None = None,
        service: str | None = None,
    ) -> list[Incident]:
        clauses: list[str] = []
        params: list[object] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if service:
            clauses.append("service = ?")
            params.append(service)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 500)))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT incident_json FROM incidents {where_sql} ORDER BY updated_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [Incident.model_validate_json(r["incident_json"]) for r in rows]

    def record_audit(
        self,
        incident_id: str,
        event_type: str,
        actor: str,
        detail: str,
    ) -> AuditEntry:
        entry = AuditEntry(
            audit_id=f"aud-{uuid.uuid4().hex[:10]}",
            incident_id=incident_id,
            event_type=event_type,
            actor=actor,
            detail=detail,
            created_at=utc_now_iso(),
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_logs (
                    audit_id, incident_id, event_type, actor, detail, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.audit_id,
                    entry.incident_id,
                    entry.event_type,
                    entry.actor,
                    entry.detail,
                    entry.created_at,
                ),
            )
            self._conn.commit()
        return entry

    def list_audit(self, incident_id: str | None = None, limit: int = 100) -> list[AuditEntry]:
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            if incident_id:
                rows = self._conn.execute(
                    """
                    SELECT * FROM audit_logs WHERE incident_id = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (incident_id, safe_limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
        return [
            AuditEntry(
                audit_id=r["audit_id"],
                incident_id=r["incident_id"],
                event_type=r["event_type"],
                actor=r["actor"],
                detail=r["detail"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def count_incidents(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM incidents").fetchone()
        return int(row["cnt"]) if row else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
