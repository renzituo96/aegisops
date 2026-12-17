"""Unit and full live end-to-end integration tests for AegisOps."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.core.knowledge_base import RunbookKnowledgeBase
from app.core.policy_guard import PolicyGuard
from app.core.service_registry import ServiceRegistry, set_service_registry
from app.database import Database, set_db
from app.main import app as aegis_app
from app.models import RiskLevel


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live_env(tmp_path_factory: pytest.TempPathFactory):
    """Spin up a live target_app server + isolated SQLite DB & safe log dir."""
    tmp_dir: Path = tmp_path_factory.mktemp("aegisops_e2e")
    safe_log_dir = tmp_dir / "sim_logs"
    safe_log_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_dir / "test_aegisops.db"
    port = _free_port()

    # Configure target_app to use isolated temp safe_log_dir
    import target_app.main as target_mod

    target_mod.state.safe_log_dir = safe_log_dir
    target_mod.state.reset_all()

    config = uvicorn.Config(target_mod.app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    target_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            r = httpx.get(f"{target_url}/health", timeout=1.0)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.15)
    else:
        raise RuntimeError("Target app test server failed to start")

    # Override AegisOps settings & DB cleanly for isolated tests
    import os

    os.environ["AEGIS_RUNTIME_MODE"] = "local"
    os.environ["AEGIS_LLM_MODE"] = "mock"
    os.environ["TARGET_APP_URL"] = target_url
    os.environ["SAFE_LOG_DIR"] = str(safe_log_dir)
    os.environ["AEGIS_DB_PATH"] = str(db_path)
    os.environ["REMEDIATION_COOLDOWN_SECONDS"] = "5"
    os.environ["CIRCUIT_BREAKER_MAX_FAILURES"] = "3"
    get_settings.cache_clear()

    db = Database(db_path=db_path)
    set_db(db)

    client = TestClient(aegis_app)
    yield {
        "client": client,
        "db": db,
        "target_url": target_url,
        "safe_log_dir": safe_log_dir,
    }

    server.should_exit = True
    thread.join(timeout=5)
    set_db(None)
    get_settings.cache_clear()


def test_runbook_rag_retrieval(live_env) -> None:
    kb = RunbookKnowledgeBase(db=live_env["db"], settings=get_settings())
    assert len(kb.list_all()) >= 5

    r1 = kb.search("内存溢出 503 服务不可用", alertname="DemoAppServiceDown", service="demo-app")
    assert r1 and r1[0]["id"] == "rb-service-down"

    r2 = kb.search("磁盘日志空间暴涨", alertname="DemoAppLogDiskHigh", service="demo-app")
    assert r2 and r2[0]["id"] == "rb-disk-log-bloat"

    r3 = kb.search("Nginx 502 上游超时", alertname="DemoAppUpstreamSlow5xx", service="demo-nginx")
    assert r3 and r3[0]["id"] == "rb-upstream-502"

    r4 = kb.search("版本发布报错回滚", alertname="DemoAppReleaseErrorSpike", service="demo-app")
    assert r4 and r4[0]["id"] == "rb-bad-release-rollback"


def test_policy_guard_security_invariants(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "guard.db")
    settings = Settings(
        aegis_db_path=str(tmp_path / "guard.db"),
        allowed_targets="demo-app,demo-nginx",
        remediation_cooldown_seconds=60,
        circuit_breaker_max_failures=2,
    )
    guard = PolicyGuard(db=db, settings=settings)

    # 1) Block hallucinated/arbitrary shell action
    d_bad = guard.evaluate(
        action_id="rm -rf /var/log", target="demo-app", llm_risk_level=RiskLevel.L2
    )
    assert d_bad.blocked and not d_bad.allowed

    # 2) Block unauthorized target
    d_target = guard.evaluate(
        action_id="restart_service", target="prod-payment-db", llm_risk_level=RiskLevel.L2
    )
    assert d_target.blocked and not d_target.allowed

    # 3) Authoritative L3 override: LLM cannot downgrade rollback_release to L2
    d_override = guard.evaluate(
        action_id="rollback_release", target="demo-app", llm_risk_level=RiskLevel.L2
    )
    assert d_override.allowed
    assert d_override.effective_risk_level == RiskLevel.L3
    assert d_override.require_approval is True
    assert d_override.overridden_from_llm is True

    # 3b) Manual-approval service override: even restart_service targeting minishop-mysql MUST wait for approval!
    reg = ServiceRegistry(settings=settings)
    guard_cmdb = PolicyGuard(db=db, settings=settings, registry=reg)
    d_db = guard_cmdb.evaluate(
        action_id="restart_service", target="minishop-mysql", llm_risk_level=RiskLevel.L2
    )
    assert d_db.allowed
    assert d_db.effective_risk_level == RiskLevel.L3
    assert d_db.require_approval is True
    assert d_db.overridden_from_llm is True
    assert "人工审批" in d_db.reason

    # 4) Circuit breaker trips after repeated failures
    inc = db.create_incident(
        fingerprint="fp-cb",
        title="CB test",
        alertname="DemoAppServiceDown",
        service="demo-app",
        severity="critical",
    )
    for _ in range(2):
        db.create_remediation_action(
            incident_id=inc["id"],
            action_id="restart_service",
            target="demo-app",
            params={},
            risk_level="L2",
            status="failed",
            policy_reason="simulated failure",
        )
    d_cb = guard.evaluate(
        action_id="restart_service", target="demo-app", llm_risk_level=RiskLevel.L2
    )
    assert d_cb.blocked and not d_cb.allowed


def test_e2e_l2_service_crash_auto_heal(live_env) -> None:
    client: TestClient = live_env["client"]
    client.post("/api/v1/chaos/reset?clear_db=true")

    resp = client.post(
        "/api/v1/chaos/trigger",
        json={"scenario": "service_crash", "trigger_alert": True},
    )
    assert resp.status_code == 200
    body = resp.json()
    inc_id = body["result"]["new_incident_ids"][0]

    inc = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert inc["status"] == "resolved"
    assert inc["risk_level"] == "L2"
    assert inc["recommended_action"] == "restart_service"
    assert len(inc["diagnostic_trace"]) >= 3
    assert inc["actions"][0]["status"] == "verified"
    assert "故障复盘报告" in (inc["postmortem_md"] or "")

    # Verify target_app actually recovered to HTTP 200
    health = httpx.get(f"{live_env['target_url']}/health", timeout=3.0)
    assert health.status_code == 200


def test_e2e_l2_disk_log_bloat_auto_clean(live_env) -> None:
    client: TestClient = live_env["client"]
    resp = client.post(
        "/api/v1/chaos/trigger",
        json={"scenario": "disk_log_bloat", "trigger_alert": True},
    )
    assert resp.status_code == 200
    inc_id = resp.json()["result"]["new_incident_ids"][0]

    inc = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert inc["status"] == "resolved"
    assert inc["recommended_action"] == "clean_expired_logs"
    assert inc["actions"][0]["status"] == "verified"

    # Confirm real expired log files were actually removed from safe_log_dir
    remaining = list(live_env["safe_log_dir"].glob("expired_*.log"))
    assert len(remaining) == 0


def test_e2e_l2_upstream_latency_cross_component_rca(live_env) -> None:
    client: TestClient = live_env["client"]
    resp = client.post(
        "/api/v1/chaos/trigger",
        json={"scenario": "upstream_latency", "trigger_alert": True},
    )
    assert resp.status_code == 200
    inc_id = resp.json()["result"]["new_incident_ids"][0]

    inc = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert inc["status"] == "resolved"
    assert inc["recommended_action"] == "clear_upstream_fault"
    assert "上游" in inc["rca"]["root_cause"]
    assert inc["actions"][0]["status"] == "verified"


def test_e2e_l3_bad_release_approval_and_rollback(live_env) -> None:
    client: TestClient = live_env["client"]
    resp = client.post(
        "/api/v1/chaos/trigger",
        json={"scenario": "bad_release", "trigger_alert": True},
    )
    assert resp.status_code == 200
    inc_id = resp.json()["result"]["new_incident_ids"][0]

    inc = client.get(f"/api/v1/incidents/{inc_id}").json()
    # Must be intercepted as L3 awaiting human approval!
    assert inc["status"] == "awaiting_approval"
    assert inc["risk_level"] == "L3"
    assert inc["recommended_action"] == "rollback_release"
    action_id = inc["actions"][0]["id"]
    assert inc["actions"][0]["status"] == "pending_approval"

    # Before approval, target must STILL be on v2.0.0-buggy (no unauthorized auto change)
    st_before = httpx.get(f"{live_env['target_url']}/internal/status", timeout=3.0).json()
    assert st_before["version"] == "v2.0.0-buggy"

    # Human approves the L3 rollback
    dec = client.post(
        f"/api/v1/approvals/{action_id}/decision",
        json={
            "approved": True,
            "operator": "ops-lead",
            "comment": "确认 v2.0.0-buggy 引发 500，批准回滚至稳定版",
        },
    )
    assert dec.status_code == 200
    inc_after = dec.json()["incident"]
    assert inc_after["status"] == "resolved"
    assert inc_after["actions"][0]["status"] == "verified"
    assert inc_after["actions"][0]["approved_by"] == "ops-lead"
    assert "故障复盘报告" in (inc_after["postmortem_md"] or "")

    # After approval, target must be rolled back to v1.4.2-stable
    st_after = httpx.get(f"{live_env['target_url']}/internal/status", timeout=3.0).json()
    assert st_after["version"] == "v1.4.2-stable"
    assert st_after["release_error_rate"] == 0.0


def test_e2e_alert_storm_noise_reduction_and_dashboard(live_env) -> None:
    client: TestClient = live_env["client"]
    client.post("/api/v1/chaos/reset?clear_db=true")

    resp = client.post(
        "/api/v1/chaos/trigger",
        json={"scenario": "alert_storm", "trigger_alert": True},
    )
    assert resp.status_code == 200
    result = resp.json()["result"]
    assert result["received_alerts"] == 20
    assert len(result["new_incident_ids"]) == 1
    assert result["deduplicated_count"] == 19

    metrics = client.get("/api/v1/dashboard/metrics").json()
    assert metrics["total_alerts_received"] == 20
    assert metrics["deduplicated_alerts"] == 19
    assert metrics["noise_reduction_rate"] == 95.0

    # Verify UI, live telemetry, and Prometheus /metrics endpoints return HTTP 200
    assert client.get("/").status_code == 200
    assert client.get("/health").status_code == 200
    tel = client.get("/api/v1/telemetry/live")
    assert tel.status_code == 200
    tel_body = tel.json()
    assert len(tel_body["series"]) >= 8
    assert len(tel_body["containers"]) >= 5
    assert "risk_distribution" in metrics
    prom_text = client.get("/metrics").text
    assert "aegisops_noise_reduction_percent" in prom_text

    # Verify simplified production UI has NO chaos/auto-discover controls and exposes 2-role onboarding
    html = client.get("/").text
    assert "故障演练矩阵" not in html
    assert "自动发现" not in html
    assert "已接入服务" in html
    assert "+ 接入服务" in html


def test_zero_script_service_onboarding_and_file_sd(live_env, tmp_path: Path) -> None:
    """Verify Web API onboarding updates services.yaml, Prometheus File-SD JSON, SOP, and manual approval guard."""
    import json

    client: TestClient = live_env["client"]
    cfg_path = tmp_path / "services.yaml"
    sd_dir = tmp_path / "sd"
    kb_dir = tmp_path / "knowledge"
    kb_dir.mkdir(parents=True, exist_ok=True)

    temp_reg = ServiceRegistry(
        config_path=cfg_path,
        sd_dir=sd_dir,
        knowledge_dir=kb_dir,
        settings=get_settings(),
    )
    set_service_registry(temp_reg)
    try:
        # Confirm deprecated Docker Label auto-discovery endpoint is removed
        assert client.post("/api/v1/services/discover").status_code in (404, 405)

        # 1) Onboard an AI-auto HTTP service
        r1 = client.post(
            "/api/v1/services",
            json={
                "name": "pay-service",
                "target": "http://pay-service:8090/health",
                "role": "auto",
                "subtitle": "支付核心服务",
                "expect_keyword": '"code":200',
            },
        )
        assert r1.status_code == 200
        body1 = r1.json()
        assert body1["ok"] is True
        assert body1["service"]["role"] == "auto"
        assert body1["sd_sync"]["http_api"] == 1

        # 2) Onboard a manual-approval TCP database
        r2 = client.post(
            "/api/v1/services",
            json={
                "name": "pay-redis",
                "target": "pay-redis:6379",
                "role": "manual",
                "subtitle": "支付缓存",
            },
        )
        assert r2.status_code == 200
        assert r2.json()["service"]["role"] == "manual"
        assert r2.json()["sd_sync"]["tcp"] == 1

        # 3) Verify Prometheus File-SD JSON files written atomically with binary auto/manual labels
        api_sd = json.loads((sd_dir / "sd_http_api.json").read_text(encoding="utf-8"))
        tcp_sd = json.loads((sd_dir / "sd_tcp.json").read_text(encoding="utf-8"))
        assert api_sd[0]["targets"] == ["http://pay-service:8090/health"]
        assert api_sd[0]["labels"]["role"] == "auto"
        assert tcp_sd[0]["targets"] == ["pay-redis:6379"]
        assert tcp_sd[0]["labels"]["role"] == "manual"

        # 4) Verify default baseline Runbooks auto-created
        assert (kb_dir / "rb_auto_pay-service.yaml").exists()
        assert (kb_dir / "rb_auto_pay-redis.yaml").exists()

        # 5) Verify PolicyGuard immediately enforces manual approval on role='manual' and allows auto on role='auto'
        guard = PolicyGuard(db=live_env["db"], settings=get_settings(), registry=temp_reg)
        d_app = guard.evaluate(
            action_id="restart_service", target="pay-service", llm_risk_level=RiskLevel.L2
        )
        assert d_app.allowed and d_app.require_approval is False
        d_db = guard.evaluate(
            action_id="restart_service", target="pay-redis", llm_risk_level=RiskLevel.L2
        )
        assert d_db.allowed and d_db.effective_risk_level == RiskLevel.L3
        assert d_db.require_approval is True

        # 6) Verify GET /api/v1/services lists both
        listing = client.get("/api/v1/services").json()
        names = [s["name"] for s in listing["items"]]
        assert "pay-service" in names and "pay-redis" in names

        # 7) Remove both services and verify File-SD & auto Runbooks cleaned up
        d1 = client.delete("/api/v1/services/pay-service")
        d2 = client.delete("/api/v1/services/pay-redis")
        assert d1.status_code == 200 and d2.status_code == 200
        assert json.loads((sd_dir / "sd_http_api.json").read_text(encoding="utf-8")) == []
        assert json.loads((sd_dir / "sd_tcp.json").read_text(encoding="utf-8")) == []
        assert not (kb_dir / "rb_auto_pay-service.yaml").exists()
        assert not (kb_dir / "rb_auto_pay-redis.yaml").exists()
    finally:
        set_service_registry(None)
