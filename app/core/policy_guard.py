"""Deterministic Security Policy & Guardrail Engine.

Interview Highlight:
Never blindly trust an LLM's suggested command or risk classification.
All remediation actions must pass:
  1. Structured Action Whitelist (no arbitrary shell commands)
  2. Target Service/Container Whitelist
  3. Authoritative Minimum Risk Level Enforcement (L3 override)
  4. Circuit Breaker (prevents infinite restart loops)
  5. Cooldown Window (prevents action flapping)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from app.config import Settings, get_settings
from app.core.service_registry import ServiceRegistry, get_service_registry
from app.database import Database, get_db, parse_iso
from app.models import PolicyDecision, RiskLevel


@dataclass(frozen=True)
class ActionSpec:
    action_id: str
    title: str
    min_risk_level: RiskLevel
    description: str
    idempotent: bool = True


ACTION_REGISTRY: dict[str, ActionSpec] = {
    "observe_only": ActionSpec(
        action_id="observe_only",
        title="仅只读观察与告警归档",
        min_risk_level=RiskLevel.L1,
        description="不执行任何写变更，仅输出根因报告与告警通知。",
    ),
    "restart_service": ActionSpec(
        action_id="restart_service",
        title="优雅重启异常服务实例",
        min_risk_level=RiskLevel.L2,
        description="重启白名单内异常无响应/OOM 服务实例并验证 /health 恢复。",
    ),
    "clean_expired_logs": ActionSpec(
        action_id="clean_expired_logs",
        title="清理受控目录过期大日志",
        min_risk_level=RiskLevel.L2,
        description="严格限定在安全日志白名单目录内清理过期 .log 文件并核验空间释放。",
    ),
    "clear_upstream_fault": ActionSpec(
        action_id="clear_upstream_fault",
        title="释放上游阻塞连接池并恢复网关",
        min_risk_level=RiskLevel.L2,
        description="刷新后端阻塞连接池、恢复上游延迟并验证 Nginx 5xx 归零。",
    ),
    "rollback_release": ActionSpec(
        action_id="rollback_release",
        title="回滚生产业务版本至稳定基线",
        min_risk_level=RiskLevel.L3,
        description="高危生产变更：将异常新版本回滚至上一稳定版本（强制人工审批）。",
    ),
    "restart_database": ActionSpec(
        action_id="restart_database",
        title="恢复/重启有状态数据库实例",
        min_risk_level=RiskLevel.L3,
        description="高危数据层变更：重启或拉起有状态数据库容器（强制人工审批并校验业务读写）。",
    ),
    "scale_service": ActionSpec(
        action_id="scale_service",
        title="调整服务副本数/限流配额",
        min_risk_level=RiskLevel.L3,
        description="高危容量变更：涉及资源成本与流量拓扑调整（强制人工审批）。",
    ),
}

RISK_ORDER = {RiskLevel.L1: 1, RiskLevel.L2: 2, RiskLevel.L3: 3}


class PolicyGuard:
    """Enforces deterministic guardrails over every AI-recommended remediation."""

    def __init__(
        self,
        db: Database | None = None,
        settings: Settings | None = None,
        registry: ServiceRegistry | None = None,
    ) -> None:
        self.db = db or get_db()
        self.settings = settings or get_settings()
        self.registry = registry or get_service_registry()

    def evaluate(
        self,
        *,
        action_id: str,
        target: str,
        llm_risk_level: RiskLevel,
    ) -> PolicyDecision:
        # 1. Action whitelist check
        spec = ACTION_REGISTRY.get(action_id)
        if spec is None:
            return PolicyDecision(
                allowed=False,
                effective_risk_level=RiskLevel.L3,
                require_approval=True,
                blocked=True,
                reason=f"安全阻断：动作 '{action_id}' 不在受控白名单中，拒绝执行（防 AI 幻觉任意命令）。",
            )

        # L1 observe_only never mutates state
        if spec.action_id == "observe_only":
            return PolicyDecision(
                allowed=True,
                effective_risk_level=RiskLevel.L1,
                require_approval=False,
                blocked=False,
                reason="L1 只读观察策略：仅留存根因分析与通知，不执行写操作。",
            )

        # 2. Target whitelist check (Settings + CMDB services.yaml)
        allowed_targets = self.registry.all_allowed_targets()
        if target not in allowed_targets:
            return PolicyDecision(
                allowed=False,
                effective_risk_level=RiskLevel.L3,
                require_approval=True,
                blocked=True,
                reason=f"安全阻断：目标 '{target}' 不在允许操作白名单 ({', '.join(allowed_targets)}) 内。",
            )

        # 3. Authoritative approval override (manual-role services & high-risk actions MUST wait for human approval)
        overridden = False
        effective_risk = llm_risk_level
        if RISK_ORDER[spec.min_risk_level] > RISK_ORDER[llm_risk_level]:
            effective_risk = spec.min_risk_level
            overridden = True

        manual_role_override = False
        if self.registry.requires_manual_approval(target) and effective_risk != RiskLevel.L3:
            effective_risk = RiskLevel.L3
            overridden = True
            manual_role_override = True

        # 4. Circuit Breaker: check repeated failures in last 15 minutes
        recent_target_actions = self.db.get_recent_actions_for_target(
            target=target, within_seconds=900
        )
        recent_failures = sum(
            1 for a in recent_target_actions if a["status"] in ("failed", "rolled_back")
        )
        if recent_failures >= self.settings.circuit_breaker_max_failures:
            return PolicyDecision(
                allowed=False,
                effective_risk_level=RiskLevel.L3,
                require_approval=True,
                blocked=True,
                overridden_from_llm=overridden,
                reason=(
                    f"熔断器触发：目标 '{target}' 近 15 分钟内已失败 {recent_failures} 次 "
                    f"(阈值 {self.settings.circuit_breaker_max_failures})，已停止自动自愈并升级人工。"
                ),
            )

        # 5. Manual approval actions always require human confirmation
        if effective_risk == RiskLevel.L3:
            extra_note = ""
            if manual_role_override:
                extra_note = f"（服务 '{target}' 已设为人工审批保护，AI 不可直接操作）"
            elif overridden:
                extra_note = "（系统安全策略强制要求人工审批）"
            return PolicyDecision(
                allowed=True,
                effective_risk_level=RiskLevel.L3,
                require_approval=True,
                blocked=False,
                overridden_from_llm=overridden,
                reason=f"人工审批拦截：{spec.title} 需管理员确认批准后方可执行。{extra_note}",
            )

        # 6. L2 Cooldown check (prevent restart flapping)
        cooldown = self.settings.remediation_cooldown_seconds
        recent_same = self.db.get_recent_actions_for_target(
            target=target, action_id=action_id, within_seconds=cooldown
        )
        executed_recent = [
            a for a in recent_same if a["status"] in ("running", "verified", "failed", "rolled_back")
        ]
        if executed_recent:
            last_ts = parse_iso(executed_recent[0]["created_at"])
            ago = (
                int((datetime.now(timezone.utc) - last_ts).total_seconds())
                if last_ts
                else 0
            )
            return PolicyDecision(
                allowed=True,
                effective_risk_level=RiskLevel.L2,
                require_approval=True,
                blocked=False,
                overridden_from_llm=overridden,
                reason=(
                    f"冷却防抖保护：目标 '{target}' 在 {ago}s 前刚执行过 {action_id} "
                    f"(冷却窗口 {cooldown}s)，已转为人工确认以防频繁震荡。"
                ),
            )

        # 7. Check global L2 auto-remediation toggle
        if not self.settings.auto_remediate_l2:
            return PolicyDecision(
                allowed=True,
                effective_risk_level=RiskLevel.L2,
                require_approval=True,
                blocked=False,
                reason="全局开关 AUTO_REMEDIATE_L2=false，L2 动作转为人工审批模式。",
            )

        return PolicyDecision(
            allowed=True,
            effective_risk_level=RiskLevel.L2,
            require_approval=False,
            blocked=False,
            overridden_from_llm=overridden,
            reason=f"AI 自动审批放行：命中受控动作 '{spec.title}'，自动执行恢复并验证结果。",
        )
