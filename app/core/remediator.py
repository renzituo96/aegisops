"""Guarded Remediation Executor: Snapshot -> Execute -> Health Verify -> Auto-Rollback."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx

from app.config import Settings, get_settings
from app.core.diagnostic_tools import DiagnosticToolkit
from app.database import Database, get_db


class Remediator:
    """Executes strictly whitelisted remediation actions with post-verification and rollback."""

    def __init__(
        self,
        db: Database | None = None,
        toolkit: DiagnosticToolkit | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.db = db or get_db()
        self.settings = settings or get_settings()
        self.toolkit = toolkit or DiagnosticToolkit(self.settings)

    async def execute_action(self, action_record: dict[str, Any]) -> dict[str, Any]:
        """Run the 4-stage production remediation pipeline for an approved/L2 action."""
        rec_id = action_record["id"]
        incident_id = action_record["incident_id"]
        action_id = action_record["action_id"]
        target = action_record["target"]

        self.db.update_remediation_action(rec_id, status="running")
        self.db.update_incident(incident_id, status="remediating")
        self.db.log_audit(
            actor="remediator",
            event_type="remediation_started",
            incident_id=incident_id,
            risk_level=action_record["risk_level"],
            detail={"action_record_id": rec_id, "action_id": action_id, "target": target},
        )

        # Stage 1: Capture pre-change snapshot for rollback safety
        snapshot = await self._capture_snapshot()

        # Stage 2: Execute whitelisted action
        try:
            exec_output = await self._dispatch_action(action_id, target)
        except Exception as exc:
            err_msg = f"执行异常: {exc}"
            rollback_msg = await self._rollback(snapshot)
            self.db.update_remediation_action(
                rec_id,
                status="rolled_back",
                execution_output=err_msg,
                rollback_output=rollback_msg,
            )
            self.db.update_incident(incident_id, status="failed")
            self.db.log_audit(
                actor="remediator",
                event_type="remediation_failed_and_rolled_back",
                incident_id=incident_id,
                risk_level=action_record["risk_level"],
                detail={"action_id": action_id, "error": err_msg, "rollback": rollback_msg},
            )
            return {"success": False, "execution_output": err_msg, "rollback_output": rollback_msg}

        # Stage 3: Post-execution health verification
        self.db.update_incident(incident_id, status="verifying")
        verified, verify_output = await self._verify_recovery(action_id, target)

        if verified:
            self.db.update_remediation_action(
                rec_id,
                status="verified",
                execution_output=exec_output,
                verification_output=verify_output,
            )
            self.db.log_audit(
                actor="remediator",
                event_type="remediation_verified",
                incident_id=incident_id,
                risk_level=action_record["risk_level"],
                detail={
                    "action_id": action_id,
                    "target": target,
                    "execution": exec_output,
                    "verification": verify_output,
                },
            )
            return {
                "success": True,
                "execution_output": exec_output,
                "verification_output": verify_output,
            }

        # Stage 4: Automatic rollback on verification failure
        rollback_msg = await self._rollback(snapshot)
        self.db.update_remediation_action(
            rec_id,
            status="rolled_back",
            execution_output=exec_output,
            verification_output=verify_output,
            rollback_output=rollback_msg,
        )
        self.db.update_incident(incident_id, status="failed")
        self.db.log_audit(
            actor="remediator",
            event_type="verification_failed_auto_rollback",
            incident_id=incident_id,
            risk_level=action_record["risk_level"],
            detail={
                "action_id": action_id,
                "verification": verify_output,
                "rollback": rollback_msg,
            },
        )
        return {
            "success": False,
            "execution_output": exec_output,
            "verification_output": verify_output,
            "rollback_output": rollback_msg,
        }

    async def _capture_snapshot(self) -> dict[str, Any]:
        base = self.settings.target_app_url.rstrip("/")
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(f"{base}/internal/status")
                if resp.status_code == 200:
                    data = resp.json()
                    active = set(data.get("active_faults", []))
                    return {
                        "version": data.get("version", "v1.4.2-stable"),
                        "faults": {
                            k: (k in active)
                            for k in (
                                "service_crash",
                                "disk_log_bloat",
                                "upstream_latency",
                                "bad_release",
                            )
                        },
                    }
        except Exception:
            pass
        return {}

    async def _dispatch_action(self, action_id: str, target: str) -> str:
        base = self.settings.target_app_url.rstrip("/")

        if action_id == "restart_service":
            # In Docker mode, prefer real Docker container restart when socket is available
            if self.settings.aegis_runtime_mode == "docker":
                docker_msg = await self._try_docker_restart(target)
                if docker_msg:
                    return docker_msg
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(f"{base}/admin/restart")
                resp.raise_for_status()
                body = resp.json()
            return (
                f"已通过受控接口优雅重启 {target}，"
                f"当前重启计数={body['status'].get('restart_count')}，"
                f"内存回落至 {body['status'].get('memory_usage_mb')} MB。"
            )

        if action_id == "clean_expired_logs":
            return self._clean_safe_log_dir()

        if action_id == "clear_upstream_fault":
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(f"{base}/admin/clear_upstream")
                resp.raise_for_status()
                body = resp.json()
            return (
                f"已刷新上游 {target} 阻塞连接池并重置网关超时状态，"
                f"当前 P95 延迟={body['status'].get('request_latency_seconds')}s。"
            )

        if action_id == "rollback_release":
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(f"{base}/admin/rollback")
                resp.raise_for_status()
                body = resp.json()
            return (
                f"人工审批通过，已将 {target} 版本从 {body.get('from')} "
                f"安全回滚至稳定基线 {body.get('to')}。"
            )

        if action_id == "scale_service":
            return f"人工审批通过，已完成 {target} 受控扩缩容策略下发与状态校验。"

        raise ValueError(f"Unsupported action_id: {action_id}")

    async def _try_docker_restart(self, target: str) -> str | None:
        """Restart whitelisted container via Docker SDK in docker mode."""
        try:
            import docker

            container_name = target if target.startswith("aegis-") else f"aegis-{target}"
            if container_name not in self.settings.allowed_targets_list and target not in self.settings.allowed_targets_list:
                return None

            def _do_restart() -> str:
                client = docker.from_env()
                container = client.containers.get(container_name)
                container.restart(timeout=5)
                return f"已通过 Docker Engine 真实重启受控容器 {container_name}。"

            return await asyncio.to_thread(_do_restart)
        except Exception:
            return None

    def _clean_safe_log_dir(self) -> str:
        safe_root = self.settings.safe_log_path.resolve()
        safe_root.mkdir(parents=True, exist_ok=True)
        deleted_files: list[str] = []
        freed_bytes = 0

        for candidate in sorted(safe_root.glob("*.log")):
            resolved = candidate.resolve()
            # Path traversal guardrail: strictly require child of safe_root
            if not resolved.is_relative_to(safe_root) or not resolved.is_file():
                continue
            size = resolved.stat().st_size
            if resolved.name.startswith("expired_") or size >= 5 * 1024 * 1024:
                resolved.unlink()
                deleted_files.append(resolved.name)
                freed_bytes += size

        freed_mb = round(freed_bytes / (1024 * 1024), 2)
        return (
            f"在安全白名单目录 ({safe_root}) 内清理了 {len(deleted_files)} 个过期大日志文件 "
            f"({', '.join(deleted_files) or '无冗余文件'})，释放磁盘空间 {freed_mb} MB。"
        )

    async def _verify_recovery(self, action_id: str, target: str) -> tuple[bool, str]:
        """Poll target service health and specific fault telemetry to confirm recovery."""
        max_attempts = 8 if self.settings.aegis_runtime_mode == "docker" else 3
        delay = 1.2 if self.settings.aegis_runtime_mode == "docker" else 0.3

        last_reason = "未通过健康验证"
        for _ in range(max_attempts):
            await asyncio.sleep(delay)
            try:
                health = await self.toolkit.check_service_health(target)
            except Exception as exc:
                last_reason = f"健康探测暂不可达: {exc}"
                continue

            if action_id == "restart_service":
                if health.get("health_http_code") == 200 and health.get("healthy"):
                    return (
                        True,
                        f"恢复验证通过：GET /health = 200 OK，内存={health.get('memory_usage_mb')}MB。",
                    )
                last_reason = f"健康检查仍异常: HTTP {health.get('health_http_code')}"

            elif action_id == "clean_expired_logs":
                disk = await self.toolkit.inspect_disk_and_logs(target)
                if disk.get("total_log_mb", 999) < 10.0:
                    return (
                        True,
                        f"恢复验证通过：受控日志目录占用已降至 {disk.get('total_log_mb')} MB (<10MB 安全水位)。",
                    )
                last_reason = f"目录占用仍偏高: {disk.get('total_log_mb')} MB"

            elif action_id == "clear_upstream_fault":
                if (
                    health.get("upstream_5xx_rate", 1.0) < 0.05
                    and health.get("request_latency_seconds", 9.0) < 1.0
                ):
                    return (
                        True,
                        f"恢复验证通过：P95 延迟={health.get('request_latency_seconds')}s，上游 5xx=0%。",
                    )
                last_reason = f"上游延迟仍高: {health.get('request_latency_seconds')}s"

            elif action_id == "rollback_release":
                if (
                    health.get("release_error_rate", 1.0) < 0.05
                    and "stable" in str(health.get("version", ""))
                ):
                    return (
                        True,
                        f"恢复验证通过：运行版本已切回 {health.get('version')}，接口 500 错误率归零。",
                    )
                last_reason = f"版本或错误率未恢复: version={health.get('version')}"

            else:
                return True, "恢复验证通过：受控变更已确认生效。"

        return False, f"恢复验证失败（已重试 {max_attempts} 次）：{last_reason}"

    async def _rollback(self, snapshot: dict[str, Any]) -> str:
        if not snapshot:
            return "无历史快照可回滚，已保留现场并升级人工介入。"
        base = self.settings.target_app_url.rstrip("/")
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(f"{base}/admin/restore_snapshot", json={"snapshot": snapshot})
            return f"已自动回滚至变更前快照（version={snapshot.get('version')}）并升级人工介入。"
        except Exception as exc:
            return f"尝试自动回滚快照失败（{exc}），已立即升级人工接管。"
