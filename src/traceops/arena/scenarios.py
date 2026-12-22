"""AIOpsLab-inspired Fault Arena with 4 realistic multi-service incident scenarios."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models import AlertEvent, Severity


@dataclass(frozen=True)
class FaultScenario:
    scenario_id: str
    title: str
    description: str
    alert_service: str
    alert_name: str
    severity: Severity
    alert_summary: str
    expected_root_cause_service: str
    expected_category: str
    # Directed edges (caller -> callee): faults propagate callee -> caller in symptoms
    topology_edges: list[tuple[str, str]]
    logs: list[dict[str, str]]
    metrics: list[dict[str, Any]]
    traces: list[dict[str, Any]]
    git_diffs: list[dict[str, str]]
    runbook_hint: str
    remediation: dict[str, str]
    tags: list[str] = field(default_factory=list)

    def to_alert(self) -> AlertEvent:
        return AlertEvent(
            alert_id=f"arena-{self.scenario_id}",
            source="fault_arena",
            service=self.alert_service,
            alert_name=self.alert_name,
            severity=self.severity,
            summary=self.alert_summary,
            timestamp="2026-12-22T02:14:00Z",
            labels={"env": "prod", "scenario": self.scenario_id},
            scenario_id=self.scenario_id,
        )


SCENARIOS: dict[str, FaultScenario] = {
    "bad_commit_npe": FaultScenario(
        scenario_id="bad_commit_npe",
        title="Bad Deploy NullPointerException Spike",
        description="A recent deploy on order-service dropped a null guard on coupon metadata.",
        alert_service="api-gateway",
        alert_name="High5xxErrorRate",
        severity="critical",
        alert_summary="api-gateway 5xx rate jumped from 0.2% to 18.4% in 3m",
        expected_root_cause_service="order-service",
        expected_category="code_regression",
        topology_edges=[
            ("api-gateway", "order-service"),
            ("order-service", "postgres-orders"),
        ],
        logs=[
            {
                "ts": "2026-12-22T02:11:10Z",
                "service": "order-service",
                "level": "ERROR",
                "line": "order-service.log:482",
                "msg": (
                    "NullPointerException at OrderPricing.java:118 "
                    "coupon.getDiscountRate() is null (user=alice@example.com)"
                ),
            },
            {
                "ts": "2026-12-22T02:11:18Z",
                "service": "order-service",
                "level": "ERROR",
                "line": "order-service.log:519",
                "msg": (
                    "POST /internal/orders failed with 500 "
                    "(token=sk-live_secret_1234567890abcdef)"
                ),
            },
            {
                "ts": "2026-12-22T02:12:02Z",
                "service": "api-gateway",
                "level": "ERROR",
                "line": "gateway.log:901",
                "msg": "Upstream order-service returned HTTP 500 for /api/v1/checkout",
            },
            {
                "ts": "2026-12-22T02:10:00Z",
                "service": "postgres-orders",
                "level": "INFO",
                "line": "pg.log:112",
                "msg": "checkpoint complete: wrote 42 buffers (0.3%)",
            },
        ],
        metrics=[
            {
                "service": "order-service",
                "metric": "http_5xx_rate_pct",
                "baseline": 0.1,
                "current": 22.8,
                "first_anomaly_ts": "2026-12-22T02:11:05Z",
                "anomaly": True,
            },
            {
                "service": "api-gateway",
                "metric": "http_5xx_rate_pct",
                "baseline": 0.2,
                "current": 18.4,
                "first_anomaly_ts": "2026-12-22T02:12:00Z",
                "anomaly": True,
            },
            {
                "service": "postgres-orders",
                "metric": "cpu_pct",
                "baseline": 28.0,
                "current": 29.4,
                "first_anomaly_ts": "",
                "anomaly": False,
            },
        ],
        traces=[
            {
                "trace_id": "tr-1001",
                "service": "api-gateway",
                "span": "POST /api/v1/checkout",
                "ts": "2026-12-22T02:12:02Z",
                "status": "ERROR",
                "duration_ms": 48.0,
                "note": "upstream HTTP 500",
            },
            {
                "trace_id": "tr-1001",
                "service": "order-service",
                "span": "OrderPricing.applyCoupon",
                "ts": "2026-12-22T02:11:10Z",
                "status": "ERROR",
                "duration_ms": 12.0,
                "note": "NullPointerException",
            },
        ],
        git_diffs=[
            {
                "sha": "a3f291c",
                "service": "order-service",
                "ts": "2026-12-22T02:09:30Z",
                "author": "dev-bot",
                "title": "refactor(pricing): simplify coupon discount calculation",
                "diff": (
                    "- if (coupon != null && coupon.getDiscountRate() != null) {\n"
                    "+ return subtotal.multiply(coupon.getDiscountRate());"
                ),
            }
        ],
        runbook_hint=(
            "If 5xx spike starts within 5m of a commit removing null guards, rollback first."
        ),
        remediation={
            "action_type": "rollback_commit",
            "title": "Rollback order-service commit a3f291c",
            "risk_level": "medium",
            "command_preview": "git revert --no-edit a3f291c && deploy order-service",
            "reason": (
                "Deploy a3f291c at 02:09:30Z removed null guard right before NPEs at 02:11:10Z."
            ),
        },
        tags=["code_regression", "deploy", "npe"],
    ),
    "db_pool_exhaustion": FaultScenario(
        scenario_id="db_pool_exhaustion",
        title="Database Connection Pool Exhaustion",
        description="Unbounded batch export saturated HikariCP pool on billing-service.",
        alert_service="billing-service",
        alert_name="CheckoutLatencyP99Critical",
        severity="critical",
        alert_summary="billing-service P99 latency spiked from 180ms to 9400ms",
        expected_root_cause_service="postgres-billing",
        expected_category="resource_exhaustion",
        topology_edges=[
            ("api-gateway", "billing-service"),
            ("billing-service", "postgres-billing"),
        ],
        logs=[
            {
                "ts": "2026-12-22T02:10:15Z",
                "service": "postgres-billing",
                "level": "ERROR",
                "line": "pg-billing.log:771",
                "msg": (
                    "remaining connection slots are reserved for "
                    "non-replication superuser connections"
                ),
            },
            {
                "ts": "2026-12-22T02:10:40Z",
                "service": "billing-service",
                "level": "ERROR",
                "line": "billing.log:304",
                "msg": (
                    "HikariPool-1 - Connection is not available, "
                    "request timed out after 5000ms (active=20, idle=0)"
                ),
            },
            {
                "ts": "2026-12-22T02:11:30Z",
                "service": "api-gateway",
                "level": "WARN",
                "line": "gateway.log:1108",
                "msg": "Slow upstream response from billing-service: 9120ms",
            },
        ],
        metrics=[
            {
                "service": "postgres-billing",
                "metric": "active_connections_pct",
                "baseline": 34.0,
                "current": 100.0,
                "first_anomaly_ts": "2026-12-22T02:10:10Z",
                "anomaly": True,
            },
            {
                "service": "billing-service",
                "metric": "p99_latency_ms",
                "baseline": 180.0,
                "current": 9400.0,
                "first_anomaly_ts": "2026-12-22T02:10:38Z",
                "anomaly": True,
            },
        ],
        traces=[
            {
                "trace_id": "tr-2002",
                "service": "billing-service",
                "span": "HikariCP.getConnection",
                "ts": "2026-12-22T02:10:40Z",
                "status": "ERROR",
                "duration_ms": 5001.0,
                "note": "pool exhausted",
            },
            {
                "trace_id": "tr-2002",
                "service": "postgres-billing",
                "span": "pg.connect",
                "ts": "2026-12-22T02:10:15Z",
                "status": "ERROR",
                "duration_ms": 0.0,
                "note": "max_connections reached",
            },
        ],
        git_diffs=[],
        runbook_hint="Scale pool/max_connections carefully and throttle concurrent export jobs.",
        remediation={
            "action_type": "scale_pool",
            "title": "Throttle export job concurrency and raise max_connections safely",
            "risk_level": "medium",
            "command_preview": "kubectl set env deploy/billing-service EXPORT_MAX_CONCURRENCY=2",
            "reason": (
                "postgres-billing hit 100% connection slots before billing-service pool timeouts."
            ),
        },
        tags=["database", "pool_exhaustion"],
    ),
    "downstream_timeout_cascade": FaultScenario(
        scenario_id="downstream_timeout_cascade",
        title="Downstream Timeout Cascade (Victim vs Root Cause)",
        description=(
            "payment-provider latency triggered retries in payment-service "
            "and timeouts in api-gateway."
        ),
        alert_service="api-gateway",
        alert_name="GatewayTimeoutSpike",
        severity="high",
        alert_summary="api-gateway experiencing 42% 504 Gateway Timeout responses",
        expected_root_cause_service="payment-provider",
        expected_category="dependency_timeout",
        topology_edges=[
            ("api-gateway", "checkout-service"),
            ("checkout-service", "payment-service"),
            ("payment-service", "payment-provider"),
        ],
        logs=[
            {
                "ts": "2026-12-22T02:08:20Z",
                "service": "payment-provider",
                "level": "ERROR",
                "line": "psp-proxy.log:88",
                "msg": "Upstream gateway timeout (>12000ms) from external PSP endpoint",
            },
            {
                "ts": "2026-12-22T02:08:45Z",
                "service": "payment-service",
                "level": "WARN",
                "line": "payment.log:214",
                "msg": "Retry 3/3 to payment-provider failed after 4000ms",
            },
            {
                "ts": "2026-12-22T02:09:10Z",
                "service": "checkout-service",
                "level": "ERROR",
                "line": "checkout.log:412",
                "msg": "SocketTimeoutException calling payment-service",
            },
            {
                "ts": "2026-12-22T02:09:30Z",
                "service": "api-gateway",
                "level": "ERROR",
                "line": "gateway.log:1503",
                "msg": "504 Gateway Timeout from checkout-service",
            },
        ],
        metrics=[
            {
                "service": "payment-provider",
                "metric": "p99_latency_ms",
                "baseline": 240.0,
                "current": 12400.0,
                "first_anomaly_ts": "2026-12-22T02:08:15Z",
                "anomaly": True,
            },
            {
                "service": "payment-service",
                "metric": "retry_rate_pct",
                "baseline": 0.5,
                "current": 64.0,
                "first_anomaly_ts": "2026-12-22T02:08:40Z",
                "anomaly": True,
            },
            {
                "service": "api-gateway",
                "metric": "http_504_rate_pct",
                "baseline": 0.1,
                "current": 42.0,
                "first_anomaly_ts": "2026-12-22T02:09:28Z",
                "anomaly": True,
            },
        ],
        traces=[
            {
                "trace_id": "tr-3003",
                "service": "api-gateway",
                "span": "POST /pay",
                "ts": "2026-12-22T02:09:30Z",
                "status": "ERROR",
                "duration_ms": 12500.0,
                "note": "504 timeout",
            },
            {
                "trace_id": "tr-3003",
                "service": "payment-provider",
                "span": "psp.charge",
                "ts": "2026-12-22T02:08:20Z",
                "status": "ERROR",
                "duration_ms": 12005.0,
                "note": "external timeout",
            },
        ],
        git_diffs=[],
        runbook_hint="Open circuit breaker on payment-service to stop retry amplification.",
        remediation={
            "action_type": "adjust_config",
            "title": "Enable circuit breaker and reduce retries on payment-service",
            "risk_level": "low",
            "command_preview": (
                "traceops config set payment-service PSP_MAX_RETRIES=1 CIRCUIT_BREAKER=open"
            ),
            "reason": "payment-provider degraded first (02:08:15Z), causing retry storm upstream.",
        },
        tags=["timeout", "cascade", "pave"],
    ),
    "env_config_drift": FaultScenario(
        scenario_id="env_config_drift",
        title="Environment Config Drift (Auth Audience Mismatch)",
        description="A config push changed JWT_AUDIENCE on auth-service, rejecting valid tokens.",
        alert_service="auth-service",
        alert_name="Unauthorized401Spike",
        severity="high",
        alert_summary="auth-service 401 rate jumped from 0.4% to 71.2%",
        expected_root_cause_service="auth-service",
        expected_category="config_drift",
        topology_edges=[
            ("api-gateway", "auth-service"),
        ],
        logs=[
            {
                "ts": "2026-12-22T02:05:12Z",
                "service": "auth-service",
                "level": "ERROR",
                "line": "auth.log:190",
                "msg": "JWT verification failed: expected aud='prod-api-v2', got aud='prod-api'",
            },
            {
                "ts": "2026-12-22T02:05:45Z",
                "service": "api-gateway",
                "level": "WARN",
                "line": "gateway.log:440",
                "msg": "High 401 rate returned by auth-service",
            },
        ],
        metrics=[
            {
                "service": "auth-service",
                "metric": "http_401_rate_pct",
                "baseline": 0.4,
                "current": 71.2,
                "first_anomaly_ts": "2026-12-22T02:05:10Z",
                "anomaly": True,
            }
        ],
        traces=[
            {
                "trace_id": "tr-4004",
                "service": "auth-service",
                "span": "jwt.verify",
                "ts": "2026-12-22T02:05:12Z",
                "status": "ERROR",
                "duration_ms": 2.1,
                "note": "audience mismatch",
            }
        ],
        git_diffs=[
            {
                "sha": "9d81e4b",
                "service": "auth-service",
                "ts": "2026-12-22T02:04:50Z",
                "author": "ops-sync",
                "title": "chore(config): update JWT audience env var",
                "diff": "- JWT_AUDIENCE=prod-api\n+ JWT_AUDIENCE=prod-api-v2",
            }
        ],
        runbook_hint="Revert mismatched JWT_AUDIENCE or roll out dual-audience validation first.",
        remediation={
            "action_type": "adjust_config",
            "title": "Revert JWT_AUDIENCE back to prod-api on auth-service",
            "risk_level": "low",
            "command_preview": "kubectl set env deploy/auth-service JWT_AUDIENCE=prod-api",
            "reason": "Config commit 9d81e4b changed JWT_AUDIENCE 20s before 401 spike started.",
        },
        tags=["config_drift", "auth"],
    ),
}


def list_scenarios() -> list[FaultScenario]:
    return list(SCENARIOS.values())


def get_scenario(scenario_id: str) -> FaultScenario | None:
    return SCENARIOS.get(scenario_id)
