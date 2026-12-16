"""Automatic SRE Postmortem Report Generator and Knowledge Feedback Loop."""

from __future__ import annotations

from typing import Any

from app.database import Database, get_db


def generate_postmortem_markdown(incident: dict[str, Any]) -> str:
    """Render an SRE-standard Markdown Postmortem document from an incident record."""
    rca = incident.get("rca") or {}
    trace = incident.get("diagnostic_trace") or []
    actions = incident.get("actions") or []
    runbooks = incident.get("matched_runbooks") or []

    evidence_md = "\n".join(f"- {item}" for item in rca.get("evidence", [])) or "- 无附加证据"
    trace_md = (
        "\n".join(
            f"{step.get('step')}. `{step.get('tool')}` ({step.get('duration_ms', 0)}ms) → {step.get('summary')}"
            for step in trace
        )
        or "1. 未执行外部工具调用"
    )
    runbook_md = (
        "\n".join(
            f"- `{rb.get('id')}` **{rb.get('title')}** (相关度 {rb.get('score')})"
            for rb in runbooks
        )
        or "- 无命中历史 SOP"
    )

    if actions:
        action_lines = []
        for a in actions:
            approval_info = (
                f"（审批人: `{a['approved_by']}`, 备注: {a.get('approval_comment') or '无'}）"
                if a.get("approved_by")
                else ""
            )
            action_lines.append(
                f"- 动作 `{a['action_id']}` | 目标 `{a['target']}` | 风险等级 **{a['risk_level']}** | 状态 `{a['status']}`{approval_info}\n"
                f"  - 策略说明：{a.get('policy_reason', '')}\n"
                f"  - 执行结果：{a.get('execution_output') or '未执行'}\n"
                f"  - 恢复验证：{a.get('verification_output') or '无'}"
            )
        actions_md = "\n".join(action_lines)
    else:
        actions_md = "- L1 只读观察，未执行写变更。"

    action_items = _suggest_action_items(incident.get("alertname", ""), rca.get("recommended_action", ""))
    action_items_md = "\n".join(f"- [ ] {item}" for item in action_items)

    return f"""# 故障复盘报告 (Postmortem) — Incident #{incident['id']}

## 1. 故障概览
| 维度 | 内容 |
| :--- | :--- |
| **事件标题** | {incident.get('title')} |
| **告警规则** | `{incident.get('alertname')}` |
| **受影响服务** | `{incident.get('service')}` |
| **严重级别 / 风险分级** | `{incident.get('severity')}` / **{incident.get('risk_level') or 'L1'}** |
| **最终状态** | `{incident.get('status')}` |
| **告警收敛统计** | 共接收 {incident.get('alert_count', 1)} 条，抑制重复 {incident.get('suppressed_count', 0)} 条 |
| **诊断耗时 (MTTD)** | {incident.get('mttd_seconds') or 0} 秒 |
| **恢复耗时 (MTTR)** | {incident.get('mttr_seconds') or 0} 秒 |
| **诊断引擎** | `{rca.get('engine', 'N/A')}` (置信度 {round(float(rca.get('confidence', 0)) * 100)}%) |

## 2. 根因结论与业务影响
- **根本原因**：{rca.get('root_cause', '待补充')}
- **业务影响**：{rca.get('impact', '待评估')}
- **推理摘要**：{rca.get('reasoning_summary', '')}

## 3. 证据链与只读工具调查轨迹
### 核心证据
{evidence_md}

### AI 只读工具调用过程
{trace_md}

### 命中的知识库 Runbook
{runbook_md}

## 4. 处置与安全护栏审计
{actions_md}

## 5. 防复发改进项 (Action Items)
{action_items_md}
"""


def _suggest_action_items(alertname: str, action: str) -> list[str]:
    if action == "restart_service" or "Down" in alertname:
        return [
            "排查内存泄露热点，配置容器内存限额告警前置阈值（如 75% 提前预警）。",
            "在 CI 阶段增加长稳压测，为服务补齐存活探针 (Liveness) 与就绪探针 (Readiness)。",
        ]
    if action == "clean_expired_logs" or "Disk" in alertname:
        return [
            "为应用日志接入 logrotate 自动轮转与最大保留天数策略。",
            "生产环境禁止常开 DEBUG 级别 SQL 追踪日志，配置 CI 配置巡检拦截。",
        ]
    if action == "clear_upstream_fault" or "Upstream" in alertname:
        return [
            "为后端数据库连接池配置最大等待超时、慢查询熔断与连接泄漏监控。",
            "在 Nginx 层配置合理的 `proxy_read_timeout` 与降级熔断页面。",
        ]
    if action == "rollback_release" or "Release" in alertname:
        return [
            "强化发布流水线金丝雀灰度发布（Canary 5% 流量观察 10 分钟后再全量）。",
            "补齐 OrderPricingV2 空值边界单元测试，纳入发布卡点门禁。",
        ]
    return [
        "复核告警阈值与抑制窗口配置，进一步降低非动作性噪音告警。",
        "将本次故障处理经验沉淀入 Runbook 知识库，提升后续检索召回率。",
    ]


def finalize_postmortem_and_learn(
    incident_id: int, db: Database | None = None
) -> str:
    """Generate postmortem markdown, store it on the incident, and feed back into KB."""
    database = db or get_db()
    incident = database.get_incident(incident_id)
    if not incident:
        return ""
    md = generate_postmortem_markdown(incident)
    database.update_incident(incident_id, postmortem_md=md)

    rca = incident.get("rca") or {}
    if rca.get("root_cause"):
        database.save_knowledge_entry(
            source_incident_id=incident_id,
            alertname=incident["alertname"],
            title=incident["title"],
            root_cause=rca["root_cause"],
            remediation_action=rca.get("recommended_action", "observe_only"),
            summary=(
                f"历史案例 #{incident_id}：告警 {incident['alertname']}，"
                f"根因为 {rca['root_cause']}，最终通过 `{rca.get('recommended_action')}` 处置完成。"
            ),
        )
    database.log_audit(
        actor="postmortem-engine",
        event_type="postmortem_generated",
        incident_id=incident_id,
        risk_level=incident.get("risk_level"),
        detail={"length": len(md), "knowledge_learned": bool(rca.get("root_cause"))},
    )
    return md
