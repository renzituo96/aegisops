"""Simulated Order Service (demo-app) with real Prometheus metrics and controlled chaos hooks.

This lightweight service acts as the monitored production target for AegisOps:
- Exposes real Prometheus metrics on /metrics
- Emits structured application & gateway logs inspectable via /internal/logs
- Supports 4 controlled, non-destructive fault scenarios via /chaos/inject
- Supports guarded administrative recovery endpoints for local/docker remediation
"""

from __future__ import annotations

import asyncio
import os
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, generate_latest
from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _resolve_safe_log_dir() -> Path:
    raw = os.getenv("SAFE_LOG_DIR", "./data/sim_logs")
    p = Path(raw)
    if not p.is_absolute():
        p = (PROJECT_ROOT / p).resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Prometheus metrics
METRIC_UP = Gauge("demo_app_up", "Service availability (1=healthy, 0=down)")
METRIC_HTTP_REQUESTS = Counter(
    "demo_app_http_requests_total", "Total HTTP requests handled", ["endpoint", "status"]
)
METRIC_HTTP_ERRORS = Counter(
    "demo_app_http_errors_total", "Total HTTP error responses", ["endpoint", "reason"]
)
METRIC_ERROR_RATE = Gauge(
    "demo_app_error_rate_ratio", "Current HTTP 5xx error ratio (0-1)"
)
METRIC_LATENCY = Gauge(
    "demo_app_request_latency_seconds", "Current P95 request latency in seconds"
)
METRIC_MEMORY = Gauge(
    "demo_app_memory_usage_mb", "Current application heap memory usage in MB"
)
METRIC_LOG_DISK = Gauge(
    "demo_app_log_disk_usage_mb", "Disk usage of controlled application log directory in MB"
)
METRIC_UPSTREAM_5XX = Gauge(
    "demo_app_upstream_5xx_rate", "Simulated upstream timeout/502 error ratio (0-1)"
)
METRIC_RELEASE_ERR = Gauge(
    "demo_app_release_error_rate", "Error ratio caused by faulty release deployment (0-1)"
)
METRIC_BUILD_INFO = Gauge(
    "demo_app_build_info", "Build and version info", ["version"]
)


class ServiceState:
    """Mutable runtime state representing the simulated production microservice."""

    def __init__(self) -> None:
        self.started_at = time.time()
        self.version = "v1.4.2-stable"
        self.previous_version = "v1.4.2-stable"
        self.restart_count = 0
        self.safe_log_dir = _resolve_safe_log_dir()
        self.faults: dict[str, bool] = {
            "service_crash": False,
            "disk_log_bloat": False,
            "upstream_latency": False,
            "bad_release": False,
        }
        self.logs: deque[str] = deque(maxlen=400)
        self.deployments: list[dict[str, Any]] = [
            {
                "version": "v1.4.2-stable",
                "deployed_at": _utc_now(),
                "operator": "ci-pipeline",
                "status": "stable",
                "changelog": "Baseline production release for order-service",
            }
        ]
        self.append_log("INFO", "order-service", "Service started cleanly on version v1.4.2-stable")
        self.sync_metrics()

    def append_log(self, level: str, component: str, message: str) -> None:
        line = f"{_utc_now()} [{level}] [{component}] {message}"
        self.logs.append(line)

    def measure_log_disk_mb(self) -> float:
        self.safe_log_dir.mkdir(parents=True, exist_ok=True)
        total_bytes = 0
        for p in self.safe_log_dir.glob("*.log"):
            if p.is_file():
                total_bytes += p.stat().st_size
        return round(total_bytes / (1024 * 1024), 2)

    def sync_metrics(self) -> dict[str, Any]:
        disk_mb = self.measure_log_disk_mb()
        if disk_mb < 10.0 and self.faults["disk_log_bloat"]:
            # Real files were cleaned externally by remediator!
            self.faults["disk_log_bloat"] = False

        crashed = self.faults["service_crash"]
        upstream_bad = self.faults["upstream_latency"]
        bad_release = self.faults["bad_release"]

        up_val = 0.0 if crashed else 1.0
        memory_mb = 486.5 if crashed else 68.4
        latency_s = 4.35 if upstream_bad else (0.42 if bad_release else 0.045)
        upstream_5xx = 0.44 if upstream_bad else 0.0
        release_err = 0.38 if bad_release else 0.0
        total_err = 1.0 if crashed else max(upstream_5xx, release_err)

        METRIC_UP.set(up_val)
        METRIC_MEMORY.set(memory_mb)
        METRIC_LATENCY.set(latency_s)
        METRIC_LOG_DISK.set(disk_mb)
        METRIC_UPSTREAM_5XX.set(upstream_5xx)
        METRIC_RELEASE_ERR.set(release_err)
        METRIC_ERROR_RATE.set(total_err)
        METRIC_BUILD_INFO.clear()
        METRIC_BUILD_INFO.labels(version=self.version).set(1)

        return {
            "healthy": not crashed,
            "up": up_val,
            "version": self.version,
            "uptime_seconds": round(time.time() - self.started_at, 1),
            "restart_count": self.restart_count,
            "memory_usage_mb": memory_mb,
            "request_latency_seconds": latency_s,
            "log_disk_usage_mb": disk_mb,
            "upstream_5xx_rate": upstream_5xx,
            "release_error_rate": release_err,
            "error_rate_ratio": total_err,
            "active_faults": [k for k, v in self.faults.items() if v],
            "safe_log_dir": str(self.safe_log_dir),
            "recent_deployments": self.deployments[-5:],
        }

    def inject_fault(self, scenario: str) -> dict[str, Any]:
        if scenario == "service_crash":
            self.faults["service_crash"] = True
            self.append_log(
                "ERROR",
                "order-service",
                "MemoryError: worker heap reached 486MB/512MB limit; event loop unresponsive",
            )
            self.append_log(
                "CRITICAL",
                "healthcheck",
                "GET /health failed with HTTP 503 Service Unavailable (worker pool deadlocked)",
            )
        elif scenario == "disk_log_bloat":
            self.faults["disk_log_bloat"] = True
            self.safe_log_dir.mkdir(parents=True, exist_ok=True)
            chunk = (
                "2026-12-01T02:14:09Z [DEBUG] [order-service] "
                "verbose_sql_trace=SELECT * FROM order_audit_archive WHERE shard=04 payload="
                + ("x" * 920)
                + "\n"
            ).encode("utf-8")
            # Create 3 realistic expired .log files totaling ~48 MB (safe on 2C4G disk)
            for idx in range(1, 4):
                fpath = self.safe_log_dir / f"expired_debug_trace_202611{idx:02d}.log"
                with open(fpath, "wb") as fp:
                    for _ in range(16000):  # ~16 MB per file
                        fp.write(chunk)
            disk_mb = self.measure_log_disk_mb()
            self.append_log(
                "WARN",
                "disk-watcher",
                f"Log directory {self.safe_log_dir} reached {disk_mb} MB (threshold 30 MB); debug log rotation stalled",
            )
            self.append_log(
                "ERROR",
                "order-service",
                "DiskSpaceLow: expired_debug_trace_*.log consuming excessive disk space",
            )
        elif scenario == "upstream_latency":
            self.faults["upstream_latency"] = True
            self.append_log(
                "ERROR",
                "demo-nginx",
                "upstream timed out (110: Connection timed out) while reading response header from upstream http://demo-app:8001/api/orders status=502",
            )
            self.append_log(
                "ERROR",
                "order-service",
                "DBConnectionPoolExhausted: 64/64 connections blocked waiting for lock; p95 latency=4.35s",
            )
        elif scenario == "bad_release":
            self.faults["bad_release"] = True
            self.previous_version = self.version
            self.version = "v2.0.0-buggy"
            self.deployments.append(
                {
                    "version": "v2.0.0-buggy",
                    "deployed_at": _utc_now(),
                    "operator": "release-bot",
                    "status": "degraded",
                    "changelog": "Refactor checkout pricing engine (untested discount null-check)",
                }
            )
            self.append_log(
                "ERROR",
                "order-service",
                "TypeError in OrderPricingV2.calculate_discount (release=v2.0.0-buggy): NoneType object is not subscriptable",
            )
            self.append_log(
                "CRITICAL",
                "order-service",
                "Release v2.0.0-buggy checkout HTTP 500 error rate jumped to 38.0% immediately after rollout",
            )
        else:
            raise ValueError(f"Unsupported chaos scenario: {scenario}")
        return self.sync_metrics()

    def reset_all(self) -> dict[str, Any]:
        for k in self.faults:
            self.faults[k] = False
        self.version = "v1.4.2-stable"
        for p in self.safe_log_dir.glob("expired_*.log"):
            try:
                p.unlink()
            except OSError:
                pass
        self.append_log("INFO", "chaos-lab", "All injected faults cleared; service restored to healthy baseline")
        return self.sync_metrics()

    def snapshot(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "previous_version": self.previous_version,
            "faults": dict(self.faults),
        }

    def restore_snapshot(self, snap: dict[str, Any]) -> dict[str, Any]:
        self.version = snap.get("version", self.version)
        self.previous_version = snap.get("previous_version", self.previous_version)
        for k, v in snap.get("faults", {}).items():
            if k in self.faults:
                self.faults[k] = bool(v)
        self.append_log("WARN", "admin", "Restored service state from pre-remediation snapshot")
        return self.sync_metrics()


state = ServiceState()


async def _traffic_ticker() -> None:
    """Emit periodic synthetic metrics & logs so Prometheus curves look alive."""
    while True:
        await asyncio.sleep(3)
        status = state.sync_metrics()
        if state.faults["service_crash"]:
            METRIC_HTTP_REQUESTS.labels(endpoint="/health", status="503").inc()
            METRIC_HTTP_ERRORS.labels(endpoint="/health", reason="oom_deadlock").inc()
        elif state.faults["upstream_latency"]:
            METRIC_HTTP_REQUESTS.labels(endpoint="/api/orders", status="502").inc()
            METRIC_HTTP_ERRORS.labels(endpoint="/api/orders", reason="upstream_timeout").inc()
        elif state.faults["bad_release"]:
            METRIC_HTTP_REQUESTS.labels(endpoint="/api/orders", status="500").inc()
            METRIC_HTTP_ERRORS.labels(endpoint="/api/orders", reason="release_v2_bug").inc()
        else:
            METRIC_HTTP_REQUESTS.labels(endpoint="/api/orders", status="200").inc()
            if status["uptime_seconds"] % 15 < 3:
                state.append_log("INFO", "order-service", f"GET /api/orders 200 OK latency=42ms version={state.version}")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    task = asyncio.create_task(_traffic_ticker())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="AegisOps Target Service (demo-app)", lifespan=lifespan)


class ChaosRequest(BaseModel):
    scenario: str


class SnapshotRequest(BaseModel):
    snapshot: dict[str, Any]


@app.get("/health")
async def health() -> dict[str, Any]:
    snap = state.sync_metrics()
    if state.faults["service_crash"]:
        METRIC_HTTP_REQUESTS.labels(endpoint="/health", status="503").inc()
        raise HTTPException(status_code=503, detail="Service deadlocked due to heap exhaustion")
    if state.faults["upstream_latency"]:
        await asyncio.sleep(0.35)
    METRIC_HTTP_REQUESTS.labels(endpoint="/health", status="200").inc()
    return {"status": "healthy", "version": snap["version"], "uptime_seconds": snap["uptime_seconds"]}


@app.get("/api/orders")
async def list_orders() -> dict[str, Any]:
    state.sync_metrics()
    if state.faults["service_crash"]:
        METRIC_HTTP_REQUESTS.labels(endpoint="/api/orders", status="503").inc()
        raise HTTPException(status_code=503, detail="Order service unavailable")
    if state.faults["upstream_latency"]:
        await asyncio.sleep(0.5)
        METRIC_HTTP_REQUESTS.labels(endpoint="/api/orders", status="502").inc()
        raise HTTPException(status_code=502, detail="Upstream DB connection pool timed out")
    if state.faults["bad_release"]:
        METRIC_HTTP_REQUESTS.labels(endpoint="/api/orders", status="500").inc()
        raise HTTPException(status_code=500, detail="OrderPricingV2 TypeError on v2.0.0-buggy")
    METRIC_HTTP_REQUESTS.labels(endpoint="/api/orders", status="200").inc()
    return {
        "version": state.version,
        "orders": [
            {"id": "ORD-1001", "status": "paid", "amount": 199.0},
            {"id": "ORD-1002", "status": "shipped", "amount": 420.5},
        ],
    }


@app.get("/metrics")
async def metrics() -> Response:
    state.sync_metrics()
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/internal/status")
async def internal_status() -> dict[str, Any]:
    return state.sync_metrics()


@app.get("/internal/logs")
async def internal_logs(lines: int = 40, keyword: str = "") -> dict[str, Any]:
    all_lines = list(state.logs)
    if keyword:
        kw = keyword.lower()
        all_lines = [line for line in all_lines if kw in line.lower()]
    return {"service": "demo-app", "count": len(all_lines[-lines:]), "lines": all_lines[-lines:]}


@app.post("/chaos/inject")
async def inject_chaos(req: ChaosRequest) -> dict[str, Any]:
    try:
        status = state.inject_fault(req.scenario)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"injected": req.scenario, "status": status}


@app.post("/chaos/reset")
async def reset_chaos() -> dict[str, Any]:
    return {"reset": True, "status": state.reset_all()}


@app.post("/admin/restart")
async def admin_restart() -> dict[str, Any]:
    """Safe L2 recovery hook simulating graceful container/process restart."""
    state.faults["service_crash"] = False
    state.restart_count += 1
    state.started_at = time.time()
    state.append_log(
        "INFO",
        "remediator",
        f"Graceful service restart completed (restart_count={state.restart_count}); heap reclaimed to 68.4MB",
    )
    return {"action": "restart_service", "result": "ok", "status": state.sync_metrics()}


@app.post("/admin/clear_upstream")
async def admin_clear_upstream() -> dict[str, Any]:
    """Safe L2 recovery hook flushing saturated upstream pool & reloading gateway."""
    state.faults["upstream_latency"] = False
    state.append_log(
        "INFO",
        "remediator",
        "Flushed stalled DB connection pool and verified upstream latency restored to 45ms",
    )
    return {"action": "clear_upstream_fault", "result": "ok", "status": state.sync_metrics()}


@app.post("/admin/rollback")
async def admin_rollback() -> dict[str, Any]:
    """L3 human-approved release rollback hook."""
    prev = state.version
    state.faults["bad_release"] = False
    state.version = "v1.4.2-stable"
    state.deployments.append(
        {
            "version": "v1.4.2-stable",
            "deployed_at": _utc_now(),
            "operator": "aegisops-approved-rollback",
            "status": "rolled_back_stable",
            "changelog": f"Rolled back faulty release {prev} -> v1.4.2-stable",
        }
    )
    state.append_log(
        "INFO",
        "remediator",
        f"Release rollback succeeded: {prev} -> v1.4.2-stable; error rate dropped to 0.0%",
    )
    return {"action": "rollback_release", "from": prev, "to": state.version, "status": state.sync_metrics()}


@app.post("/admin/restore_snapshot")
async def admin_restore_snapshot(req: SnapshotRequest) -> dict[str, Any]:
    return {"restored": True, "status": state.restore_snapshot(req.snapshot)}
