"""Optional HMAC-SHA256 webhook signature and Bearer token auth for HITL endpoints."""

from __future__ import annotations

import hashlib
import hmac
import os

from fastapi import HTTPException, Request


def compute_hmac_signature(secret: str, body: bytes) -> str:
    """Compute lowercase hex HMAC-SHA256 signature for a webhook payload."""
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


async def verify_webhook_signature(request: Request) -> None:
    """Enforce ``X-TraceOps-Signature`` when ``TRACEOPS_WEBHOOK_SECRET`` is configured."""
    secret = os.environ.get("TRACEOPS_WEBHOOK_SECRET", "").strip()
    if not secret:
        return
    provided = request.headers.get("X-TraceOps-Signature", "").strip()
    if provided.startswith("sha256="):
        provided = provided[len("sha256=") :]
    raw_body = await request.body()
    expected = compute_hmac_signature(secret, raw_body)
    if not provided or not hmac.compare_digest(provided.lower(), expected.lower()):
        raise HTTPException(status_code=401, detail="Invalid or missing webhook signature")


def verify_admin_token(request: Request) -> None:
    """Enforce ``Authorization: Bearer <token>`` when ``TRACEOPS_ADMIN_TOKEN`` is configured."""
    expected = os.environ.get("TRACEOPS_ADMIN_TOKEN", "").strip()
    if not expected:
        return
    auth_header = request.headers.get("Authorization", "").strip()
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer admin token")
    provided = auth_header[len("Bearer ") :].strip()
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid Bearer admin token")


def validate_production_security() -> None:
    """Fail-closed startup guard when ``TRACEOPS_ENV`` is ``prod`` or ``production``."""
    env = os.environ.get("TRACEOPS_ENV", "").strip().lower()
    if env not in {"prod", "production"}:
        return
    missing = [
        name
        for name in ("TRACEOPS_WEBHOOK_SECRET", "TRACEOPS_ADMIN_TOKEN")
        if not os.environ.get(name, "").strip()
    ]
    if missing:
        raise RuntimeError(
            "Production startup blocked: missing required security env var(s): "
            + ", ".join(missing)
        )
