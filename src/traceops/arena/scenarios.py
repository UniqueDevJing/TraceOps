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
    "dns_resolution_failure": FaultScenario(
        scenario_id="dns_resolution_failure",
        title="CoreDNS Resolution Flap Across Services",
        description="coredns pod restarts caused DNS lookup failures in user-service and gateway.",
        alert_service="api-gateway",
        alert_name="UpstreamDNSFailures",
        severity="critical",
        alert_summary="api-gateway and user-service failing with EAI_AGAIN / DNS timeout",
        expected_root_cause_service="coredns",
        expected_category="dns_failure",
        topology_edges=[
            ("api-gateway", "user-service"),
            ("user-service", "coredns"),
        ],
        logs=[
            {
                "ts": "2026-12-22T03:01:05Z",
                "service": "coredns",
                "level": "ERROR",
                "line": "coredns.log:144",
                "msg": "DNS plugin error: i/o timeout forwarding query for user-service.svc.local",
            },
            {
                "ts": "2026-12-22T03:01:28Z",
                "service": "user-service",
                "level": "ERROR",
                "line": "user.log:512",
                "msg": "UnknownHostException / EAI_AGAIN resolving postgres-users.internal",
            },
            {
                "ts": "2026-12-22T03:01:55Z",
                "service": "api-gateway",
                "level": "ERROR",
                "line": "gateway.log:2104",
                "msg": "502 Bad Gateway calling user-service",
            },
        ],
        metrics=[
            {
                "service": "coredns",
                "metric": "dns_error_rate_pct",
                "baseline": 0.05,
                "current": 38.4,
                "first_anomaly_ts": "2026-12-22T03:01:00Z",
                "anomaly": True,
            },
            {
                "service": "user-service",
                "metric": "http_5xx_rate_pct",
                "baseline": 0.1,
                "current": 29.0,
                "first_anomaly_ts": "2026-12-22T03:01:25Z",
                "anomaly": True,
            },
            {
                "service": "api-gateway",
                "metric": "http_5xx_rate_pct",
                "baseline": 0.2,
                "current": 19.6,
                "first_anomaly_ts": "2026-12-22T03:01:50Z",
                "anomaly": True,
            },
        ],
        traces=[
            {
                "trace_id": "tr-5005",
                "service": "coredns",
                "span": "dns.lookup",
                "ts": "2026-12-22T03:01:05Z",
                "status": "ERROR",
                "duration_ms": 2001.0,
                "note": "DNS lookup timeout",
            }
        ],
        git_diffs=[],
        runbook_hint="Check CoreDNS replica health and NodeLocal DNSCache before restarting apps.",
        remediation={
            "action_type": "annotate",
            "title": "Scale CoreDNS replicas and enable NodeLocal DNSCache review",
            "risk_level": "low",
            "command_preview": "kubectl scale deploy/coredns -n kube-system --replicas=4",
            "reason": "coredns error rate spiked first (03:01:00Z) before user-service & gateway.",
        },
        tags=["dns", "infra", "cascade"],
    ),
    "cache_stampede_redis": FaultScenario(
        scenario_id="cache_stampede_redis",
        title="Redis Hot-Key Eviction & Cache Stampede",
        description="Redis eviction burst dropped cache hit rate, overloading catalog-service.",
        alert_service="catalog-service",
        alert_name="CatalogLatencyHigh",
        severity="high",
        alert_summary="catalog-service P99 latency jumped to 4100ms after cache miss storm",
        expected_root_cause_service="redis-catalog",
        expected_category="cache_failure",
        topology_edges=[
            ("api-gateway", "catalog-service"),
            ("catalog-service", "redis-catalog"),
        ],
        logs=[
            {
                "ts": "2026-12-22T03:12:04Z",
                "service": "redis-catalog",
                "level": "ERROR",
                "line": "redis.log:990",
                "msg": "OOM command not allowed when used memory > 'maxmemory'; evicted_keys spike",
            },
            {
                "ts": "2026-12-22T03:12:30Z",
                "service": "catalog-service",
                "level": "WARN",
                "line": "catalog.log:611",
                "msg": "Cache miss storm on hot key product:top100; falling back to primary DB",
            },
        ],
        metrics=[
            {
                "service": "redis-catalog",
                "metric": "evicted_keys_per_sec",
                "baseline": 0.0,
                "current": 1420.0,
                "first_anomaly_ts": "2026-12-22T03:12:00Z",
                "anomaly": True,
            },
            {
                "service": "catalog-service",
                "metric": "p99_latency_ms",
                "baseline": 120.0,
                "current": 4100.0,
                "first_anomaly_ts": "2026-12-22T03:12:28Z",
                "anomaly": True,
            },
        ],
        traces=[
            {
                "trace_id": "tr-6006",
                "service": "redis-catalog",
                "span": "redis.SET",
                "ts": "2026-12-22T03:12:04Z",
                "status": "ERROR",
                "duration_ms": 8.0,
                "note": "maxmemory reached",
            }
        ],
        git_diffs=[],
        runbook_hint="Increase Redis maxmemory and add TTL jitter + singleflight locking.",
        remediation={
            "action_type": "adjust_config",
            "title": "Enable TTL jitter and raise redis-catalog maxmemory limit",
            "risk_level": "medium",
            "command_preview": "redis-cli CONFIG SET maxmemory 4gb",
            "reason": (
                "redis-catalog OOM evictions began at 03:12:00Z prior to catalog-service spike."
            ),
        },
        tags=["redis", "cache", "stampede"],
    ),
    "tls_cert_expiry": FaultScenario(
        scenario_id="tls_cert_expiry",
        title="Expired mTLS Certificate (With Decoy Docs Commit)",
        description=(
            "Expired certificate on payment-gateway broke calls despite an unrelated docs PR."
        ),
        alert_service="checkout-service",
        alert_name="CheckoutTLSHandshakeFailed",
        severity="critical",
        alert_summary="checkout-service cannot establish mTLS session with payment-gateway",
        expected_root_cause_service="payment-gateway",
        expected_category="tls_error",
        topology_edges=[
            ("checkout-service", "payment-gateway"),
        ],
        logs=[
            {
                "ts": "2026-12-22T03:20:02Z",
                "service": "payment-gateway",
                "level": "ERROR",
                "line": "pay-gw.log:84",
                "msg": "x509: certificate has expired or is not yet valid (mTLS cert expired)",
            },
            {
                "ts": "2026-12-22T03:20:20Z",
                "service": "checkout-service",
                "level": "ERROR",
                "line": "checkout.log:771",
                "msg": "TLS handshake failed calling payment-gateway:443",
            },
        ],
        metrics=[
            {
                "service": "payment-gateway",
                "metric": "tls_handshake_errors_per_sec",
                "baseline": 0.0,
                "current": 94.0,
                "first_anomaly_ts": "2026-12-22T03:20:00Z",
                "anomaly": True,
            },
            {
                "service": "checkout-service",
                "metric": "http_5xx_rate_pct",
                "baseline": 0.1,
                "current": 51.0,
                "first_anomaly_ts": "2026-12-22T03:20:18Z",
                "anomaly": True,
            },
        ],
        traces=[
            {
                "trace_id": "tr-7007",
                "service": "payment-gateway",
                "span": "tls.accept",
                "ts": "2026-12-22T03:20:02Z",
                "status": "ERROR",
                "duration_ms": 1.2,
                "note": "x509 certificate expired",
            }
        ],
        git_diffs=[
            {
                "sha": "d0c5f01",
                "service": "checkout-service",
                "ts": "2026-12-22T03:18:00Z",
                "author": "docs-writer",
                "title": "docs: fix typo in checkout README",
                "diff": "- chekout flow\n+ checkout flow",
            }
        ],
        runbook_hint="Rotate expired cert-manager secret; ignore unrelated README commits.",
        remediation={
            "action_type": "adjust_config",
            "title": "Force cert-manager renewal on payment-gateway TLS secret",
            "risk_level": "medium",
            "command_preview": "cmctl renew payment-gateway-mtls -n prod",
            "reason": "payment-gateway TLS cert expired at 03:20:00Z; docs commit is unrelated.",
        },
        tags=["tls", "decoy_commit", "security"],
    ),
    "memory_leak_oomkill": FaultScenario(
        scenario_id="memory_leak_oomkill",
        title="Worker Heap Leak & OOMKilled CrashLoop",
        description="Unbounded cache list caused gradual RSS climb and OOMKill on worker-service.",
        alert_service="worker-service",
        alert_name="PodOOMKilledCrashLoop",
        severity="high",
        alert_summary="worker-service restarted 6 times in 15m with exit code 137 (OOMKilled)",
        expected_root_cause_service="worker-service",
        expected_category="resource_exhaustion",
        topology_edges=[
            ("api-gateway", "worker-service"),
        ],
        logs=[
            {
                "ts": "2026-12-22T03:30:10Z",
                "service": "worker-service",
                "level": "ERROR",
                "line": "worker.log:1280",
                "msg": "java.lang.OutOfMemoryError: heap pool exhausted (exit code 137 OOMKilled)",
            }
        ],
        metrics=[
            {
                "service": "worker-service",
                "metric": "memory_usage_pct",
                "baseline": 48.0,
                "current": 99.7,
                "first_anomaly_ts": "2026-12-22T03:30:00Z",
                "anomaly": True,
            }
        ],
        traces=[
            {
                "trace_id": "tr-8008",
                "service": "worker-service",
                "span": "job.consume",
                "ts": "2026-12-22T03:30:10Z",
                "status": "ERROR",
                "duration_ms": 0.0,
                "note": "OOMKilled",
            }
        ],
        git_diffs=[],
        runbook_hint="Capture heap dump, bump limit temporarily, and bound in-memory buffer.",
        remediation={
            "action_type": "scale_pool",
            "title": "Temporarily raise worker-service memory limit to stabilize queue",
            "risk_level": "medium",
            "command_preview": "kubectl set resources deploy/worker-service --limits=memory=4Gi",
            "reason": "worker-service hit 99.7% memory usage and OOMKilled (exit 137).",
        },
        tags=["oom", "memory", "kubernetes"],
    ),
    "rate_limit_429_storm": FaultScenario(
        scenario_id="rate_limit_429_storm",
        title="External Search API 429 Quota Exhaustion",
        description="External search-vendor began returning 429, backing up search-service.",
        alert_service="search-service",
        alert_name="SearchDegradedHighErrors",
        severity="high",
        alert_summary="search-service error rate climbed to 33% due to upstream quota limits",
        expected_root_cause_service="search-vendor",
        expected_category="rate_limited",
        topology_edges=[
            ("api-gateway", "search-service"),
            ("search-service", "search-vendor"),
        ],
        logs=[
            {
                "ts": "2026-12-22T03:40:05Z",
                "service": "search-vendor",
                "level": "ERROR",
                "line": "search-egress.log:219",
                "msg": "HTTP 429 Too Many Requests: monthly quota exceeded (rate limit active)",
            },
            {
                "ts": "2026-12-22T03:40:30Z",
                "service": "search-service",
                "level": "WARN",
                "line": "search.log:440",
                "msg": "Upstream search-vendor throttled requests; returning stale fallback",
            },
        ],
        metrics=[
            {
                "service": "search-vendor",
                "metric": "http_429_rate_pct",
                "baseline": 0.0,
                "current": 58.0,
                "first_anomaly_ts": "2026-12-22T03:40:00Z",
                "anomaly": True,
            },
            {
                "service": "search-service",
                "metric": "http_5xx_rate_pct",
                "baseline": 0.2,
                "current": 33.0,
                "first_anomaly_ts": "2026-12-22T03:40:28Z",
                "anomaly": True,
            },
        ],
        traces=[
            {
                "trace_id": "tr-9009",
                "service": "search-vendor",
                "span": "vendor.query",
                "ts": "2026-12-22T03:40:05Z",
                "status": "ERROR",
                "duration_ms": 42.0,
                "note": "HTTP 429 quota exceeded",
            }
        ],
        git_diffs=[],
        runbook_hint="Enable response caching / fallback index and raise vendor rate limit tier.",
        remediation={
            "action_type": "adjust_config",
            "title": "Switch search-service to fallback local index while quota resets",
            "risk_level": "low",
            "command_preview": "traceops config set search-service SEARCH_FALLBACK_LOCAL=true",
            "reason": "search-vendor returned HTTP 429 starting at 03:40:00Z.",
        },
        tags=["rate_limit", "429", "vendor"],
    ),
    "decoy_commit_false_positive": FaultScenario(
        scenario_id="decoy_commit_false_positive",
        title="Kafka Disk Full (Trap: Unrelated CSS Commit)",
        description="kafka-broker ran out of disk right after an unrelated frontend CSS commit.",
        alert_service="event-consumer",
        alert_name="ConsumerLagExploding",
        severity="critical",
        alert_summary="event-consumer lag exceeded 250k messages and producers stalled",
        expected_root_cause_service="kafka-broker",
        expected_category="disk_full",
        topology_edges=[
            ("event-consumer", "kafka-broker"),
        ],
        logs=[
            {
                "ts": "2026-12-22T03:50:08Z",
                "service": "kafka-broker",
                "level": "ERROR",
                "line": "kafka.log:1502",
                "msg": "java.io.IOException: No space left on device (disk full on /var/lib/kafka)",
            },
            {
                "ts": "2026-12-22T03:50:40Z",
                "service": "event-consumer",
                "level": "ERROR",
                "line": "consumer.log:812",
                "msg": "Broker not available while fetching offsets from kafka-broker",
            },
        ],
        metrics=[
            {
                "service": "kafka-broker",
                "metric": "disk_usage_pct",
                "baseline": 62.0,
                "current": 100.0,
                "first_anomaly_ts": "2026-12-22T03:50:00Z",
                "anomaly": True,
            },
            {
                "service": "event-consumer",
                "metric": "consumer_lag",
                "baseline": 120.0,
                "current": 265000.0,
                "first_anomaly_ts": "2026-12-22T03:50:35Z",
                "anomaly": True,
            },
        ],
        traces=[
            {
                "trace_id": "tr-1010",
                "service": "kafka-broker",
                "span": "log.append",
                "ts": "2026-12-22T03:50:08Z",
                "status": "ERROR",
                "duration_ms": 0.0,
                "note": "ENOSPC disk full",
            }
        ],
        git_diffs=[
            {
                "sha": "c55f11a",
                "service": "event-consumer",
                "ts": "2026-12-22T03:48:00Z",
                "author": "ui-dev",
                "title": "style: adjust button padding in admin dashboard",
                "diff": "- padding: 6px;\n+ padding: 8px;",
            }
        ],
        runbook_hint=(
            "Prune expired Kafka log segments or expand PVC; ignore unrelated CSS commits."
        ),
        remediation={
            "action_type": "adjust_config",
            "title": "Tighten retention.hours on kafka-broker and expand disk PVC",
            "risk_level": "medium",
            "command_preview": (
                "kafka-configs --alter --entity-type topics --add-config retention.ms=86400000"
            ),
            "reason": "kafka-broker hit 100% disk (ENOSPC) at 03:50:00Z; CSS commit is unrelated.",
        },
        tags=["kafka", "disk_full", "decoy_commit"],
    ),
}


def list_scenarios() -> list[FaultScenario]:
    return list(SCENARIOS.values())


def get_scenario(scenario_id: str) -> FaultScenario | None:
    return SCENARIOS.get(scenario_id)
