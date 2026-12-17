"""FastAPI application entrypoint for AegisOps."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, Gauge, generate_latest

from app import __version__
from app.api.routes import router as api_router
from app.config import get_settings
from app.core.service_registry import get_service_registry
from app.core.telemetry import get_telemetry
from app.database import get_db

WEB_DIR = Path(__file__).resolve().parent / "web"


async def _telemetry_loop() -> None:
    collector = get_telemetry()
    registry = get_service_registry()
    if get_settings().aegis_runtime_mode == "docker":
        try:
            registry.sync_prometheus_sd()
        except Exception:
            pass
    tick = 0
    while True:
        try:
            await collector.sample_once(include_containers=True)
            if tick % 3 == 0 and get_settings().aegis_runtime_mode == "docker":
                await asyncio.to_thread(registry.discover_docker_labeled_services)
        except Exception:
            pass
        tick += 1
        await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    task = asyncio.create_task(_telemetry_loop())
    try:
        yield
    finally:
        task.cancel()


# Self-observability metrics exposed by AegisOps for Prometheus scraping
AEGIS_ALERTS_TOTAL = Gauge("aegisops_alerts_received_total", "Total alerts ingested by AegisOps")
AEGIS_NOISE_REDUCTION = Gauge(
    "aegisops_noise_reduction_percent", "Alert deduplication noise reduction percentage"
)
AEGIS_ACTIVE_INCIDENTS = Gauge("aegisops_active_incidents", "Current active incidents")
AEGIS_PENDING_APPROVALS = Gauge(
    "aegisops_pending_approvals", "Current L3 actions awaiting human approval"
)
AEGIS_AVG_MTTR = Gauge("aegisops_avg_mttr_seconds", "Average incident MTTR in seconds")
AEGIS_SAFE_LOG_DISK_MB = Gauge(
    "aegisops_safe_log_disk_mb", "Disk usage of controlled safe log directory in MB"
)

app = FastAPI(
    title="AegisOps — AI全自动化智能诊断与分级自愈运维平台",
    version=__version__,
    description="Lightweight AIOps platform with Alert Deduplication, Runbook RAG, ReAct RCA Agent, Guarded Auto-Remediation, and Postmortem Automation.",
    lifespan=lifespan,
)

app.include_router(api_router)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "healthy", "service": "aegisops", "version": __version__}


@app.get("/metrics")
async def metrics() -> Response:
    m = get_db().get_dashboard_metrics()
    AEGIS_ALERTS_TOTAL.set(m["total_alerts_received"])
    AEGIS_NOISE_REDUCTION.set(m["noise_reduction_rate"])
    AEGIS_ACTIVE_INCIDENTS.set(m["active_incidents"])
    AEGIS_PENDING_APPROVALS.set(m["pending_approvals"])
    AEGIS_AVG_MTTR.set(m["avg_mttr_seconds"])
    safe_dir = get_settings().safe_log_path
    disk_bytes = (
        sum(f.stat().st_size for f in safe_dir.glob("*.log") if f.is_file())
        if safe_dir.exists()
        else 0
    )
    AEGIS_SAFE_LOG_DISK_MB.set(round(disk_bytes / (1024 * 1024), 2))
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


@app.get("/", include_in_schema=False)
async def serve_dashboard() -> FileResponse:
    return FileResponse(str(WEB_DIR / "index.html"))
