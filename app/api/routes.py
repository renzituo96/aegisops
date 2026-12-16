"""REST API endpoints for webhooks, incidents, L3 approvals, chaos drills, audit, and KB."""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import APIRouter, BackgroundTasks, HTTPException, Query

from app.config import get_settings
from app.core.orchestrator import IncidentOrchestrator
from app.core.policy_guard import ACTION_REGISTRY
from app.core.telemetry import get_telemetry
from app.database import get_db
from app.models import (
    AlertItem,
    AlertmanagerWebhookPayload,
    ApprovalDecisionRequest,
    ChaosScenarioRequest,
)

router = APIRouter(prefix="/api/v1", tags=["AegisOps"])


def _get_orchestrator() -> IncidentOrchestrator:
    return IncidentOrchestrator(db=get_db(), settings=get_settings())


@router.get("/system/info")
async def system_info() -> dict[str, Any]:
    """Return runtime mode, LLM engine configuration, guardrails, and live target health."""
    settings = get_settings()
    target_health: dict[str, Any] = {"reachable": False}
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            resp = await client.get(f"{settings.target_app_url.rstrip('/')}/internal/status")
            if resp.status_code == 200:
                target_health = {"reachable": True, **resp.json()}
    except Exception as exc:
        target_health = {"reachable": False, "error": str(exc)}

    return {
        "name": "AegisOps",
        "version": "1.0.0",
        "runtime_mode": settings.aegis_runtime_mode,
        "llm_mode_configured": settings.aegis_llm_mode,
        "llm_mode_effective": settings.effective_llm_mode,
        "llm_model": settings.llm_model if settings.effective_llm_mode == "openai" else "local-expert-engine",
        "llm_base_url": settings.llm_base_url if settings.effective_llm_mode == "openai" else "built-in",
        "guardrails": {
            "auto_remediate_l2": settings.auto_remediate_l2,
            "cooldown_seconds": settings.remediation_cooldown_seconds,
            "circuit_breaker_max_failures": settings.circuit_breaker_max_failures,
            "allowed_targets": settings.allowed_targets_list,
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
    """Return real-time latency/5xx curve, container memory/CPU stats, and host RAM."""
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
# Built-in Chaos Lab (5 interview-ready reproducible fault drill scenarios)
# ------------------------------------------------------------------------------
SCENARIO_ALERT_TEMPLATES: dict[str, dict[str, Any]] = {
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


@router.post("/chaos/trigger")
async def trigger_chaos_scenario(req: ChaosScenarioRequest) -> dict[str, Any]:
    """Inject a controlled fault into target_app and optionally dispatch its Alertmanager alert."""
    settings = get_settings()
    orch = _get_orchestrator()
    scenario = req.scenario

    # Scenario 5: Alert Storm noise-reduction benchmark (20 noisy alerts -> 1 incident)
    if scenario == "alert_storm":
        alerts: list[AlertItem] = []
        for idx in range(1, 21):
            alerts.append(
                AlertItem(
                    status="firing",
                    labels={
                        "alertname": "AlertStormSynthetic" if idx <= 14 else "HighNoiseWarning",
                        "service": "demo-app",
                        "instance": f"demo-app-pod-{idx % 4}:8001",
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
        return {
            "ok": True,
            "scenario": "alert_storm",
            "mode": "instant_webhook",
            "result": res,
        }

    if scenario not in SCENARIO_ALERT_TEMPLATES:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scenario '{scenario}'. Valid: {list(SCENARIO_ALERT_TEMPLATES) + ['alert_storm']}",
        )

    # Inject real fault into target_app
    base = settings.target_app_url.rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(f"{base}/chaos/inject", json={"scenario": scenario})
            resp.raise_for_status()
            target_res = resp.json()
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"无法连接模拟业务靶场 ({base})，请确认 target_app 已启动: {exc}",
        ) from exc

    if not req.trigger_alert:
        return {
            "ok": True,
            "scenario": scenario,
            "mode": "wait_for_prometheus",
            "message": "已向靶场注入真实故障，等待 Prometheus 采集并在约 10~15 秒后经 Alertmanager 推送告警。",
            "target_status": target_res.get("status"),
        }

    tpl = SCENARIO_ALERT_TEMPLATES[scenario]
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
                annotations={
                    "summary": tpl["summary"],
                    "description": tpl["description"],
                },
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
    """Restore target_app to healthy baseline and optionally wipe demo records."""
    settings = get_settings()
    target_reset = False
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(f"{settings.target_app_url.rstrip('/')}/chaos/reset")
            target_reset = resp.status_code == 200
    except Exception:
        target_reset = False

    if clear_db:
        get_db().reset_demo_data()

    return {"ok": True, "target_reset": target_reset, "db_cleared": clear_db}
