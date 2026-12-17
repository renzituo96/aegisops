"""REST API endpoints for webhooks, incidents, L3 approvals, CMDB chaos drills, audit, and KB."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
from fastapi import APIRouter, BackgroundTasks, HTTPException, Query

from app.config import get_settings
from app.core.orchestrator import IncidentOrchestrator
from app.core.policy_guard import ACTION_REGISTRY
from app.core.service_registry import get_service_registry
from app.core.telemetry import get_telemetry
from app.database import get_db
from app.models import (
    AlertItem,
    AlertmanagerWebhookPayload,
    ApprovalDecisionRequest,
    ChaosScenarioRequest,
    ServiceOnboardRequest,
)

router = APIRouter(prefix="/api/v1", tags=["AegisOps"])


def _get_orchestrator() -> IncidentOrchestrator:
    return IncidentOrchestrator(
        db=get_db(), settings=get_settings(), registry=get_service_registry()
    )


@router.get("/system/info")
async def system_info() -> dict[str, Any]:
    """Return runtime mode, CMDB registry, LLM engine, guardrails, and live target health."""
    settings = get_settings()
    registry = get_service_registry()
    collector = get_telemetry()

    if settings.aegis_runtime_mode == "docker" and registry.services:
        snap = collector.snapshot()
        target_health = snap.get("target", {"reachable": True})
    else:
        target_health = {"reachable": False}
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                resp = await client.get(f"{settings.target_app_url.rstrip('/')}/internal/status")
                if resp.status_code == 200:
                    target_health = {"reachable": True, **resp.json()}
        except Exception as exc:
            target_health = {"reachable": False, "error": str(exc)}

    return {
        "name": "AegisOps",
        "version": "2.0.0",
        "runtime_mode": settings.aegis_runtime_mode,
        "llm_mode_configured": settings.aegis_llm_mode,
        "llm_mode_effective": settings.effective_llm_mode,
        "llm_model": settings.llm_model if settings.effective_llm_mode == "openai" else "local-expert-engine",
        "llm_base_url": settings.llm_base_url if settings.effective_llm_mode == "openai" else "built-in",
        "cmdb": registry.to_dict(),
        "guardrails": {
            "auto_remediate_l2": settings.auto_remediate_l2,
            "cooldown_seconds": settings.remediation_cooldown_seconds,
            "circuit_breaker_max_failures": settings.circuit_breaker_max_failures,
            "allowed_targets": registry.all_allowed_targets(),
            "whitelisted_actions": [
                {
                    "action_id": a.action_id,
                    "title": a.title,
                    "min_risk_level": a.min_risk_level.value,
                }
                for a in ACTION_REGISTRY.values()
            ],
        },
        "notify_channel": settings.notify_webhook_type,
        "target_app": target_health,
    }


@router.get("/dashboard/metrics")
async def dashboard_metrics() -> dict[str, Any]:
    return get_db().get_dashboard_metrics()


@router.get("/telemetry/live")
async def live_telemetry() -> dict[str, Any]:
    """Return real-time latency/5xx curve, CMDB container stats, and host RAM."""
    collector = get_telemetry()
    if collector.has_data:
        return collector.snapshot()
    return await collector.sample_once(include_containers=True)


@router.post("/alerts/webhook")
async def receive_alertmanager_webhook(
    payload: AlertmanagerWebhookPayload,
    background_tasks: BackgroundTasks,
    sync: bool = Query(default=False, description="Run RCA pipeline synchronously if true"),
) -> dict[str, Any]:
    """Standard Prometheus Alertmanager webhook v4 endpoint."""
    orch = _get_orchestrator()
    ingest_result = await orch.handle_webhook(payload, sync=sync)
    if not sync:
        for inc_id in ingest_result["new_incident_ids"]:
            background_tasks.add_task(orch.process_incident, inc_id)
    return {"ok": True, **ingest_result}


@router.get("/incidents")
async def list_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    status: str | None = Query(default=None),
) -> dict[str, Any]:
    items = get_db().list_incidents(limit=limit, status=status)
    return {"count": len(items), "items": items}


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: int) -> dict[str, Any]:
    inc = get_db().get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident #{incident_id} not found")
    return inc


@router.get("/approvals/pending")
async def list_pending_approvals() -> dict[str, Any]:
    items = get_db().list_pending_approvals()
    return {"count": len(items), "items": items}


@router.post("/approvals/{action_id}/decision")
async def decide_approval(
    action_id: int, req: ApprovalDecisionRequest
) -> dict[str, Any]:
    orch = _get_orchestrator()
    try:
        incident = await orch.handle_approval(
            action_id,
            approved=req.approved,
            operator=req.operator,
            comment=req.comment,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "incident": incident}


@router.get("/audit")
async def list_audit_logs(limit: int = Query(default=100, ge=1, le=300)) -> dict[str, Any]:
    items = get_db().list_audit_logs(limit=limit)
    return {"count": len(items), "items": items}


@router.get("/knowledge")
async def list_knowledge() -> dict[str, Any]:
    orch = _get_orchestrator()
    orch.kb.reload()
    items = orch.kb.list_all()
    return {"count": len(items), "items": items}


# ------------------------------------------------------------------------------
# Zero-Script Service Onboarding & CMDB Management API (Web UI + Docker Labels)
# ------------------------------------------------------------------------------
@router.get("/services")
async def list_cmdb_services() -> dict[str, Any]:
    """List all onboarded production services in CMDB with live health status."""
    registry = get_service_registry()
    snap = get_telemetry().snapshot()
    health_map = snap.get("services_health", {})
    items = []
    for svc in registry.services:
        item = dict(svc)
        item["live_health"] = health_map.get(svc["name"])
        items.append(item)
    return {"project": registry.project, "count": len(items), "items": items}


@router.post("/services")
async def onboard_service(req: ServiceOnboardRequest) -> dict[str, Any]:
    """Onboard or update a production service (auto-updates CMDB, Prometheus File-SD, and Runbook)."""
    registry = get_service_registry()
    try:
        res = registry.upsert_service(
            name=req.name,
            target=req.target,
            role=req.role,
            container=req.container,
            subtitle=req.subtitle,
            expect_keyword=req.expect_keyword,
            upstream=req.upstream,
            project_name=req.project_name,
            mem_limit_mb=req.mem_limit_mb,
            source="web_ui",
            auto_runbook=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    get_db().log_audit(
        actor="sre-console",
        event_type="service_onboarded",
        risk_level="L3" if req.role == "stateful_db" else "L2",
        detail={
            "service": req.name,
            "target": req.target,
            "role": req.role,
            "sd_sync": res["sd_sync"],
        },
    )
    # Refresh health immediately and invalidate container cache for next cycle
    collector = get_telemetry()
    collector.invalidate_container_cache()
    try:
        await collector.sample_once(include_containers=False)
    except Exception:
        pass
    return {"ok": True, **res}


@router.delete("/services/{service_name}")
async def remove_cmdb_service(service_name: str) -> dict[str, Any]:
    """Offboard a service from CMDB and Prometheus File-SD."""
    registry = get_service_registry()
    try:
        res = registry.remove_service(service_name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    get_db().log_audit(
        actor="sre-console",
        event_type="service_removed",
        risk_level="L2",
        detail={"service": service_name, "sd_sync": res["sd_sync"]},
    )
    collector = get_telemetry()
    collector.invalidate_container_cache()
    try:
        await collector.sample_once(include_containers=False)
    except Exception:
        pass
    return {"ok": True, **res}


@router.post("/services/discover")
async def trigger_docker_label_discovery() -> dict[str, Any]:
    """Scan running Docker containers for label `aegis.enable=true` and auto-onboard them."""
    registry = get_service_registry()
    discovered = await asyncio.to_thread(registry.discover_docker_labeled_services)
    if discovered:
        get_db().log_audit(
            actor="docker-discovery",
            event_type="services_auto_discovered",
            risk_level="L1",
            detail={"discovered": discovered},
        )
        collector = get_telemetry()
        collector.invalidate_container_cache()
        try:
            await collector.sample_once(include_containers=False)
        except Exception:
            pass
    return {"ok": True, "discovered": discovered, "total_services": len(registry.services)}


# ------------------------------------------------------------------------------
# Chaos Drill Scenarios (Real CMDB MiniShop Containers + Local Dev Scenarios)
# ------------------------------------------------------------------------------
CMDB_DRILL_SPECS: dict[str, dict[str, Any]] = {
    "minishop_backend_down": {
        "container": "minishop-backend",
        "instance": "http://minishop-backend:8080/api/categories/tree",
        "alertname": "ServiceDown",
        "service": "minishop-backend",
        "severity": "critical",
        "category": "availability",
        "summary": "业务服务 minishop-backend 不可用 (探活失败)",
        "description": "黑盒探针检测到 minishop-backend 业务接口不可达或未返回 code=200，容器可能已异常停止。",
    },
    "minishop_web_down": {
        "container": "minishop-web",
        "instance": "http://minishop-web:80/",
        "alertname": "ServiceDown",
        "service": "minishop-web",
        "severity": "critical",
        "category": "availability",
        "summary": "业务服务 minishop-web 不可用 (探活失败)",
        "description": "黑盒探针检测到 minishop-web 首页不可访问，用户无法打开商城。",
    },
    "minishop_mysql_down": {
        "container": "minishop-mysql",
        "instance": "minishop-mysql:3306",
        "alertname": "DatabaseDown",
        "service": "minishop-mysql",
        "severity": "critical",
        "category": "database",
        "summary": "有状态数据库/缓存 minishop-mysql 端口不可达",
        "description": "有状态数据库容器 minishop-mysql 探测失败，必须走 L3 人工审批恢复流程。",
    },
}

LOCAL_ALERT_TEMPLATES: dict[str, dict[str, Any]] = {
    "service_crash": {
        "alertname": "DemoAppServiceDown",
        "service": "demo-app",
        "severity": "critical",
        "category": "availability",
        "summary": "订单服务 demo-app 健康检查不可用 (HTTP 503)",
        "description": "目标实例 demo-app:8001 的 demo_app_up 指标降为 0，疑似内存溢出或进程僵死。",
    },
    "disk_log_bloat": {
        "alertname": "DemoAppLogDiskHigh",
        "service": "demo-app",
        "severity": "warning",
        "category": "storage",
        "summary": "应用日志目录空间占用过高 (>30MB 演示阈值)",
        "description": "受控日志目录出现大体积未轮转过期调试日志，存在磁盘打满风险。",
    },
    "upstream_latency": {
        "alertname": "DemoAppUpstreamSlow5xx",
        "service": "demo-nginx",
        "severity": "critical",
        "category": "latency",
        "summary": "网关层 Nginx 出现大量上游 502 超时与高延迟",
        "description": "代理至 demo-app 的请求出现大量 502 超时，上游 P95 延迟飙升至 4.35s。",
    },
    "bad_release": {
        "alertname": "DemoAppReleaseErrorSpike",
        "service": "demo-app",
        "severity": "critical",
        "category": "release",
        "summary": "新版本发布后核心接口 500 错误率突增 (>20%)",
        "description": "发布变更后业务错误率飙升至 38%，疑似缺陷版本 v2.0.0-buggy 上线。",
    },
}


def _create_controlled_expired_logs(safe_dir) -> float:
    safe_dir.mkdir(parents=True, exist_ok=True)
    chunk = (
        "2026-12-01T02:14:09Z [DEBUG] [minishop-backend] "
        "verbose_sql_trace=SELECT * FROM trade_order WHERE status=1 payload="
        + ("x" * 920)
        + "\n"
    ).encode("utf-8")
    for idx in range(1, 4):
        fpath = safe_dir / f"expired_debug_trace_202611{idx:02d}.log"
        with open(fpath, "wb") as fp:
            for _ in range(16000):
                fp.write(chunk)
    total = sum(p.stat().st_size for p in safe_dir.glob("*.log") if p.is_file())
    return round(total / (1024 * 1024), 2)


def _stop_whitelisted_container(container_name: str) -> str:
    import docker

    client = docker.from_env()
    c = client.containers.get(container_name)
    c.stop(timeout=5)
    return f"stopped {container_name}"


def _ensure_cmdb_containers_running() -> list[str]:
    import docker

    registry = get_service_registry()
    client = docker.from_env()
    started: list[str] = []
    # Boot stateful DBs first, then stateless apps, then gateways
    order = {"stateful_db": 0, "stateless_app": 1, "gateway": 2}
    ordered = sorted(registry.services, key=lambda s: order.get(str(s.get("role")), 5))
    for svc in ordered:
        cname = str(svc.get("container") or svc.get("name"))
        try:
            c = client.containers.get(cname)
            if c.status != "running":
                c.start()
                started.append(cname)
        except Exception:
            continue
    return started


@router.post("/chaos/trigger")
async def trigger_chaos_scenario(req: ChaosScenarioRequest) -> dict[str, Any]:
    """Trigger a controlled chaos drill on onboarded CMDB containers or local target_app."""
    settings = get_settings()
    registry = get_service_registry()
    orch = _get_orchestrator()
    scenario = req.scenario

    # 1) Alert Storm 20x benchmark (universal across local & docker)
    if scenario == "alert_storm":
        primary_svc = (
            (registry.primary_api_service() or {}).get("name", "minishop-backend")
            if settings.aegis_runtime_mode == "docker"
            else "demo-app"
        )
        alerts: list[AlertItem] = []
        for idx in range(1, 21):
            alerts.append(
                AlertItem(
                    status="firing",
                    labels={
                        "alertname": "AlertStormSynthetic" if idx <= 14 else "HighNoiseWarning",
                        "service": primary_svc,
                        "instance": f"{primary_svc}-pod-{idx % 4}",
                        "severity": "warning",
                        "category": "noise-drill",
                        "storm_group": "drill-storm-batch-1",
                        "correlate_service": "true",
                    },
                    annotations={
                        "summary": "告警风暴压测：短时突发 20 条高频重复与衍生告警",
                        "description": f"压测告警样本 #{idx}/20，用于验证指纹收敛与风暴抑制能力。",
                    },
                )
            )
        payload = AlertmanagerWebhookPayload(status="firing", alerts=alerts)
        res = await orch.handle_webhook(payload, sync=True)
        return {"ok": True, "scenario": "alert_storm", "mode": "instant_webhook", "result": res}

    # 2) Real CMDB Container Stop Drills (MiniShop Backend / Web / MySQL)
    if scenario in CMDB_DRILL_SPECS:
        spec = CMDB_DRILL_SPECS[scenario]
        if settings.aegis_runtime_mode != "docker":
            raise HTTPException(
                status_code=400, detail=f"场景 {scenario} 需要在 Docker 生产模式下运行。"
            )
        try:
            await asyncio.to_thread(_stop_whitelisted_container, spec["container"])
        except Exception as exc:
            raise HTTPException(
                status_code=502, detail=f"停止目标容器 {spec['container']} 失败: {exc}"
            ) from exc

        if not req.trigger_alert:
            return {
                "ok": True,
                "scenario": scenario,
                "mode": "wait_for_prometheus",
                "message": f"已停止真实容器 {spec['container']}，等待 Blackbox + Prometheus 探测并在约 12 秒后触发告警。",
            }

        payload = AlertmanagerWebhookPayload(
            status="firing",
            alerts=[
                AlertItem(
                    status="firing",
                    labels={
                        "alertname": spec["alertname"],
                        "service": spec["service"],
                        "instance": spec["instance"],
                        "severity": spec["severity"],
                        "category": spec["category"],
                    },
                    annotations={"summary": spec["summary"], "description": spec["description"]},
                )
            ],
        )
        res = await orch.handle_webhook(payload, sync=True)
        return {"ok": True, "scenario": scenario, "mode": "instant_webhook", "result": res}

    # 3) Controlled Disk Log Bloat (works cleanly in Docker mode without demo-app!)
    if scenario == "disk_log_bloat" and settings.aegis_runtime_mode == "docker":
        disk_mb = await asyncio.to_thread(_create_controlled_expired_logs, settings.safe_log_path)
        if not req.trigger_alert:
            return {
                "ok": True,
                "scenario": scenario,
                "mode": "wait_for_prometheus",
                "message": f"已在受控日志目录生成 {disk_mb}MB 过期日志，等待 Prometheus 触发 ControlledLogDiskHigh 告警。",
            }
        primary_svc = (registry.primary_api_service() or {}).get("name", "minishop-backend")
        payload = AlertmanagerWebhookPayload(
            status="firing",
            alerts=[
                AlertItem(
                    status="firing",
                    labels={
                        "alertname": "ControlledLogDiskHigh",
                        "service": primary_svc,
                        "instance": primary_svc,
                        "severity": "warning",
                        "category": "storage",
                    },
                    annotations={
                        "summary": f"受控日志目录空间占用过高 ({disk_mb}MB > 30MB 阈值)",
                        "description": "受控日志目录堆积大量未轮转调试日志，存在磁盘打满风险。",
                    },
                )
            ],
        )
        res = await orch.handle_webhook(payload, sync=True)
        return {"ok": True, "scenario": scenario, "mode": "instant_webhook", "result": res}

    # 4) Local simulated target_app drills (Windows development & automated pytest)
    if scenario not in LOCAL_ALERT_TEMPLATES:
        raise HTTPException(status_code=400, detail=f"Unknown scenario '{scenario}'")

    base = settings.target_app_url.rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(f"{base}/chaos/inject", json={"scenario": scenario})
            resp.raise_for_status()
            target_res = resp.json()
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"无法连接本地模拟靶场 ({base})，请确认 target_app 已启动: {exc}",
        ) from exc

    if not req.trigger_alert:
        return {
            "ok": True,
            "scenario": scenario,
            "mode": "wait_for_prometheus",
            "target_status": target_res.get("status"),
        }

    tpl = LOCAL_ALERT_TEMPLATES[scenario]
    payload = AlertmanagerWebhookPayload(
        status="firing",
        alerts=[
            AlertItem(
                status="firing",
                labels={
                    "alertname": tpl["alertname"],
                    "service": tpl["service"],
                    "instance": f"{tpl['service']}:8001",
                    "severity": tpl["severity"],
                    "category": tpl["category"],
                },
                annotations={"summary": tpl["summary"], "description": tpl["description"]},
            )
        ],
    )
    res = await orch.handle_webhook(payload, sync=True)
    return {
        "ok": True,
        "scenario": scenario,
        "mode": "instant_webhook",
        "target_status": target_res.get("status"),
        "result": res,
    }


@router.post("/chaos/reset")
async def reset_chaos_environment(
    clear_db: bool = Query(default=False, description="Also clear SQLite demo history"),
) -> dict[str, Any]:
    """Ensure all CMDB containers are running, clean expired logs, and optionally clear SQLite history."""
    settings = get_settings()
    restarted: list[str] = []
    target_reset = False

    # Always clean synthetic expired logs in SAFE_LOG_DIR
    for p in settings.safe_log_path.glob("expired_*.log"):
        try:
            p.unlink()
        except OSError:
            pass

    if settings.aegis_runtime_mode == "docker":
        try:
            restarted = await asyncio.to_thread(_ensure_cmdb_containers_running)
            target_reset = True
        except Exception:
            target_reset = False
    else:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(f"{settings.target_app_url.rstrip('/')}/chaos/reset")
                target_reset = resp.status_code == 200
        except Exception:
            target_reset = False

    if clear_db:
        get_db().reset_demo_data()

    return {
        "ok": True,
        "target_reset": target_reset,
        "containers_restarted": restarted,
        "db_cleared": clear_db,
    }
