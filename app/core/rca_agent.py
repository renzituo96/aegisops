"""AI Root Cause Analysis (RCA) Agent with ReAct Tool-Calling and Graceful Fallback."""

from __future__ import annotations

import json
import re
from typing import Any

from app.config import Settings, get_settings
from app.core.diagnostic_tools import READONLY_TOOL_SCHEMAS, DiagnosticToolkit
from app.core.knowledge_base import RunbookKnowledgeBase
from app.core.policy_guard import ACTION_REGISTRY
from app.core.service_registry import ServiceRegistry, get_service_registry
from app.models import DiagnosticStep, RCAResult, RiskLevel

ALLOWED_ACTIONS_DOC = "\n".join(
    f"- {a.action_id} (最低风险等级 {a.min_risk_level.value}): {a.title} — {a.description}"
    for a in ACTION_REGISTRY.values()
)

SYSTEM_PROMPT = f"""你是 AegisOps 平台的资深 SRE 智能根因分析专家 (RCA Agent)。
你的任务是基于告警信息、CMDB 纳管服务清单、历史 Runbook 知识库，以及调用只读诊断工具获取的真实指标、容器状态与日志，做出严谨的根因分析。

严格安全规范：
1. 你必须先调用至少 2 个只读诊断工具核实实时指标/日志/状态，禁止凭空臆断；为了缩短 MTTD 诊断耗时，推荐在第一轮直接并行调用多个相关只读工具（例如同时调用 check_service_health、query_prometheus_metrics、fetch_service_logs，若涉及磁盘/发布可一并调用 inspect_disk_and_logs 或 get_recent_deployments）。
2. 你严禁输出任何自由 Shell 命令；你只能从以下受控白名单动作中选择一个 `recommended_action`：
{ALLOWED_ACTIONS_DOC}
3. 若故障目标是有状态数据库（如 minishop-mysql，role=stateful_db），必须选择 `restart_database` 且风险等级标记为 `L3`（严禁自动静默重启数据库）。
4. `action_params.target` 必须精确填写受故障影响的真实服务/容器名（例如 `minishop-backend`、`minishop-web`、`minishop-mysql` 或 `demo-app`）。
5. 完成诊断后，请直接输出一个严格合法的 JSON 对象（不要附加额外解释），字段如下：
{{
  "root_cause": "简洁准确的中文根因结论",
  "evidence": ["基于工具返回的具体量化证据1", "证据2", "证据3"],
  "impact": "对业务与用户的影响面评估",
  "confidence": 0.92,
  "recommended_action": "白名单动作ID之一",
  "action_params": {{"target": "真实服务名"}},
  "risk_level": "L1 | L2 | L3",
  "reasoning_summary": "从告警现象 -> 证据关联 -> 根因定位 -> 推荐动作的简要推理链"
}}
"""


def _extract_json_block(text: str) -> dict[str, Any]:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    candidate = fence.group(1) if fence else text
    if not candidate.startswith("{"):
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start != -1 and end > start:
            candidate = candidate[start : end + 1]
    return json.loads(candidate)


class RCAAgent:
    """Runs Runbook RAG retrieval + ReAct diagnostic investigation for an incident."""

    def __init__(
        self,
        toolkit: DiagnosticToolkit | None = None,
        kb: RunbookKnowledgeBase | None = None,
        settings: Settings | None = None,
        registry: ServiceRegistry | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.registry = registry or get_service_registry()
        self.toolkit = toolkit or DiagnosticToolkit(self.settings, self.registry)
        self.kb = kb or RunbookKnowledgeBase(settings=self.settings)

    async def diagnose(
        self, incident: dict[str, Any]
    ) -> tuple[RCAResult, list[DiagnosticStep], list[dict[str, Any]]]:
        alertname = incident.get("alertname", "UnknownAlert")
        service = incident.get("service", "demo-app")
        title = incident.get("title", alertname)

        matched_runbooks = self.kb.search(
            query=f"{title} {alertname} {service}",
            alertname=alertname,
            service=service,
            top_k=3,
        )

        if self.settings.effective_llm_mode == "openai":
            try:
                return await self._diagnose_with_llm(
                    incident=incident,
                    matched_runbooks=matched_runbooks,
                )
            except Exception as exc:
                rca, trace = await self._diagnose_local_expert(
                    incident=incident,
                    matched_runbooks=matched_runbooks,
                    engine_label=f"local_expert_fallback (LLM降级: {type(exc).__name__})",
                )
                return rca, trace, matched_runbooks

        rca, trace = await self._diagnose_local_expert(
            incident=incident,
            matched_runbooks=matched_runbooks,
            engine_label="local_expert_engine (真实工具探测)",
        )
        return rca, trace, matched_runbooks

    async def _diagnose_with_llm(
        self,
        *,
        incident: dict[str, Any],
        matched_runbooks: list[dict[str, Any]],
    ) -> tuple[RCAResult, list[DiagnosticStep], list[dict[str, Any]]]:
        from openai import AsyncOpenAI

        client = AsyncOpenAI(
            api_key=self.settings.llm_api_key,
            base_url=self.settings.llm_base_url,
            timeout=self.settings.llm_timeout_seconds,
        )

        runbook_context = json.dumps(
            [
                {
                    "id": rb["id"],
                    "title": rb["title"],
                    "risk_level": rb["risk_level"],
                    "remediation_action_id": rb["remediation_action_id"],
                    "diagnostic_steps": rb.get("diagnostic_steps", []),
                    "sop": rb.get("sop_markdown", ""),
                }
                for rb in matched_runbooks
            ],
            ensure_ascii=False,
        )

        cmdb_summary = json.dumps(
            [
                {
                    "name": s.get("name"),
                    "role": s.get("role"),
                    "upstream": s.get("upstream"),
                    "allowed_actions": s.get("allowed_actions"),
                }
                for s in self.registry.services
            ],
            ensure_ascii=False,
        )

        user_prompt = (
            f"收到新告警事件，请开始排障：\n"
            f"- Incident ID: {incident['id']}\n"
            f"- AlertName: {incident['alertname']}\n"
            f"- Service: {incident['service']}\n"
            f"- Severity: {incident['severity']}\n"
            f"- Summary: {incident['title']}\n"
            f"- Alert Count (收敛后计数): {incident.get('alert_count', 1)}\n\n"
            f"当前 CMDB 纳管服务档案：\n{cmdb_summary}\n\n"
            f"已从 Runbook 知识库召回的参考 SOP：\n{runbook_context}\n\n"
            f"请调用只读工具核实真实情况，然后输出最终 JSON 根因分析。"
        )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ]

        trace: list[DiagnosticStep] = []
        step_idx = 0
        final_text = ""

        for _ in range(4):
            resp = await client.chat.completions.create(
                model=self.settings.llm_model,
                messages=messages,
                tools=READONLY_TOOL_SCHEMAS,
                tool_choice="auto",
                temperature=0.1,
            )
            msg = resp.choices[0].message
            tool_calls = msg.tool_calls or []

            if not tool_calls:
                final_text = msg.content or ""
                break

            messages.append(
                {
                    "role": "assistant",
                    "content": msg.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in tool_calls
                    ],
                }
            )

            for tc in tool_calls:
                step_idx += 1
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {"service": incident["service"]}
                data, summary, elapsed_ms = await self.toolkit.execute(tc.function.name, args)
                preview = json.dumps(data, ensure_ascii=False)[:480]
                trace.append(
                    DiagnosticStep(
                        step=step_idx,
                        tool=tc.function.name,
                        arguments=args,
                        summary=summary,
                        duration_ms=elapsed_ms,
                        raw_preview=preview,
                    )
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(data, ensure_ascii=False)[:2500],
                    }
                )

        if not final_text:
            messages.append(
                {
                    "role": "user",
                    "content": "你已收集足够证据，请立即输出最终 JSON 根因分析对象，不要再调用工具。",
                }
            )
            resp = await client.chat.completions.create(
                model=self.settings.llm_model,
                messages=messages,
                temperature=0.1,
            )
            final_text = resp.choices[0].message.content or ""

        parsed = _extract_json_block(final_text)
        risk_raw = str(parsed.get("risk_level", "L1")).upper()
        risk_enum = RiskLevel(risk_raw) if risk_raw in ("L1", "L2", "L3") else RiskLevel.L1
        action_params = parsed.get("action_params") or {}
        if not action_params.get("target"):
            action_params["target"] = incident.get("service", "demo-app")

        rca = RCAResult(
            root_cause=str(parsed.get("root_cause", "未识别根因")),
            evidence=[str(e) for e in parsed.get("evidence", [])],
            impact=str(parsed.get("impact", "需进一步确认业务影响")),
            confidence=float(parsed.get("confidence", 0.85)),
            recommended_action=str(parsed.get("recommended_action", "observe_only")),
            action_params=action_params,
            risk_level=risk_enum,
            reasoning_summary=str(parsed.get("reasoning_summary", "")),
            engine=f"llm:{self.settings.llm_model}",
        )
        return rca, trace, matched_runbooks

    async def _diagnose_local_expert(
        self,
        *,
        incident: dict[str, Any],
        matched_runbooks: list[dict[str, Any]],
        engine_label: str,
    ) -> tuple[RCAResult, list[DiagnosticStep]]:
        """Deterministic SRE diagnosis engine driven by REAL live diagnostic tool probes."""
        alertname = incident.get("alertname", "")
        service = incident.get("service", "demo-app")
        trace: list[DiagnosticStep] = []

        async def run_probe(tool: str, args: dict[str, Any]) -> dict[str, Any]:
            data, summary, elapsed_ms = await self.toolkit.execute(tool, args)
            trace.append(
                DiagnosticStep(
                    step=len(trace) + 1,
                    tool=tool,
                    arguments=args,
                    summary=summary,
                    duration_ms=elapsed_ms,
                    raw_preview=json.dumps(data, ensure_ascii=False)[:480],
                )
            )
            return data

        health = await run_probe("check_service_health", {"service": service})
        metrics_res = await run_probe(
            "query_prometheus_metrics", {"service": service, "metric_query": ""}
        )
        logs_res = await run_probe(
            "fetch_service_logs", {"service": service, "lines": 25, "keyword": ""}
        )

        # Branch 1: Real CMDB Docker services (e.g. MiniShop)
        if self.settings.aegis_runtime_mode == "docker" and self.registry.get_service(service):
            cstate = health.get("container_state") or {}
            log_lines = logs_res.get("lines", [])
            last_log = log_lines[-1] if log_lines else "无最新日志"

            if "Disk" in alertname or "Log" in alertname:
                disk = await run_probe("inspect_disk_and_logs", {"service": service})
                return (
                    RCAResult(
                        root_cause=f"受控日志目录堆积过期日志文件达 {disk.get('total_log_mb')} MB，超过 30MB 安全阈值",
                        evidence=[
                            f"目录扫描：{disk.get('safe_log_dir')} 共 {disk.get('file_count')} 个日志文件，总计 {disk.get('total_log_mb')} MB",
                            f"宿主机剩余磁盘：{disk.get('disk_free_gb')} GB",
                        ],
                        impact="若持续增长可能引发宿主机磁盘打满影响业务写入。",
                        confidence=0.95,
                        recommended_action="clean_expired_logs",
                        action_params={"target": service},
                        risk_level=RiskLevel.L2,
                        reasoning_summary="命中 SOP [rb-disk-log-bloat]，执行白名单安全清理释放磁盘空间。",
                        engine=engine_label,
                    ),
                    trace,
                )

            if self.registry.is_stateful_db(service) or alertname in ("MiniShopMySQLDown", "DatabaseDown"):
                return (
                    RCAResult(
                        root_cause=f"有状态数据库 {service} 不可达（容器状态={cstate.get('status')}，探针={health.get('probe_detail')}）",
                        evidence=[
                            f"容器状态：{cstate.get('name')} status={cstate.get('status')} exit_code={cstate.get('exit_code')}",
                            f"端口探测：{health.get('probe_detail')}",
                            f"最新日志：{last_log[:180]}",
                        ],
                        impact="商城全部依赖数据库的下单、查询与鉴权接口将报错，属于 P0 核心数据层故障。",
                        confidence=0.96,
                        recommended_action="restart_database",
                        action_params={"target": service},
                        risk_level=RiskLevel.L3,
                        reasoning_summary="CMDB 标记为 stateful_db，严禁自动静默重启，交由 PolicyGuard 拦截进入 L3 人工审批。",
                        engine=engine_label,
                    ),
                    trace,
                )

            if not health.get("healthy") or alertname in ("MiniShopBackendDown", "MiniShopWebDown", "ServiceDown", "ServiceLatencyHigh"):
                return (
                    RCAResult(
                        root_cause=f"业务服务 {service} 探测失败（容器状态={cstate.get('status')}，{health.get('probe_detail')}）",
                        evidence=[
                            f"容器状态：{cstate.get('name')} status={cstate.get('status')} exit_code={cstate.get('exit_code')} oom={cstate.get('oom_killed')}",
                            f"业务拨测：{health.get('probe_detail')}",
                            f"最新日志：{last_log[:180]}",
                        ],
                        impact=f"MiniShop {service} 服务不可用，直接影响线上用户访问。",
                        confidence=0.94,
                        recommended_action="restart_service",
                        action_params={"target": service},
                        risk_level=RiskLevel.L2,
                        reasoning_summary=f"确认 {service} 为无状态服务且异常中断，执行 L2 受控拉起/重启并自动校验业务恢复。",
                        engine=engine_label,
                    ),
                    trace,
                )

            return (
                RCAResult(
                    root_cause=f"告警风暴或瞬时抖动（{alertname}），实时拨测确认 {service} 当前运行健康",
                    evidence=[
                        f"实时拨测：{health.get('probe_detail')}，耗时 {health.get('latency_ms')}ms",
                        f"告警收敛：累计合并 {incident.get('alert_count', 1)} 条，抑制 {incident.get('suppressed_count', 0)} 条",
                    ],
                    impact="当前无业务受损，归档观察。",
                    confidence=0.9,
                    recommended_action="observe_only",
                    action_params={"target": service},
                    risk_level=RiskLevel.L1,
                    reasoning_summary="实时探活正常，采用 L1 只读观察避免过度响应。",
                    engine=engine_label,
                ),
                trace,
            )

        # Branch 2: Local target_app simulation mode (for Windows dev & pytest)
        metrics = metrics_res.get("metrics", {})
        log_lines: list[str] = logs_res.get("lines", [])
        active_faults: list[str] = health.get("active_faults", [])

        need_disk = (
            "disk" in alertname.lower()
            or "log" in alertname.lower()
            or "disk_log_bloat" in active_faults
            or metrics.get("demo_app_log_disk_usage_mb", 0) > 20
        )
        disk_info: dict[str, Any] = {}
        if need_disk:
            disk_info = await run_probe("inspect_disk_and_logs", {"service": service})

        need_deploy = (
            "release" in alertname.lower()
            or "bad_release" in active_faults
            or metrics.get("demo_app_release_error_rate", 0) > 0.1
            or "buggy" in str(health.get("version", ""))
        )
        deploy_info: dict[str, Any] = {}
        if need_deploy:
            deploy_info = await run_probe("get_recent_deployments", {"service": service})

        if (
            "bad_release" in active_faults
            or metrics.get("demo_app_release_error_rate", 0) > 0.15
            or alertname == "DemoAppReleaseErrorSpike"
        ):
            cur_ver = deploy_info.get("current_version", health.get("version", "v2.0.0-buggy"))
            err_pct = round(metrics.get("demo_app_release_error_rate", 0.38) * 100, 1)
            err_sample = next(
                (ln for ln in reversed(log_lines) if "TypeError" in ln or "v2.0.0-buggy" in ln),
                "OrderPricingV2 TypeError on v2.0.0-buggy",
            )
            return (
                RCAResult(
                    root_cause=f"新发布版本 {cur_ver} 引入空指针/类型缺陷，导致核心下单接口 500 错误率飙升至 {err_pct}%",
                    evidence=[
                        f"变更关联：最近一次发布将版本切换为 {cur_ver}（状态 degraded）",
                        f"实时指标：demo_app_release_error_rate = {err_pct}%（超过 20% 告警阈值）",
                        f"报错日志：{err_sample}",
                    ],
                    impact="线上订单结算接口大面积返回 HTTP 500，直接影响交易转化，属于 P1 核心故障。",
                    confidence=0.96,
                    recommended_action="rollback_release",
                    action_params={"target": "demo-app", "to_version": "v1.4.2-stable"},
                    risk_level=RiskLevel.L3,
                    reasoning_summary=(
                        "通过对比指标异常时间点与发布变更记录，确认错误由新版本 v2.0.0-buggy 引起；"
                        "匹配 SOP [rb-bad-release-rollback]，交由安全护栏拦截并走 L3 人工审批。"
                    ),
                    engine=engine_label,
                ),
                trace,
            )

        if (
            "service_crash" in active_faults
            or metrics.get("demo_app_up", 1.0) == 0.0
            or health.get("health_http_code") == 503
            or alertname == "DemoAppServiceDown"
        ):
            mem_mb = metrics.get("demo_app_memory_usage_mb", health.get("memory_usage_mb", 486.5))
            err_sample = next(
                (ln for ln in reversed(log_lines) if "MemoryError" in ln or "503" in ln),
                "MemoryError: worker heap exhausted; /health returned 503",
            )
            return (
                RCAResult(
                    root_cause=f"订单服务 demo-app 内存堆耗尽 ({mem_mb}MB) 导致事件循环死锁，健康探针持续返回 HTTP 503",
                    evidence=[
                        f"健康探测：GET /health 返回 HTTP {health.get('health_http_code')}，healthy={health.get('healthy')}",
                        f"实时指标：demo_app_up = {metrics.get('demo_app_up', 0)}，demo_app_memory_usage_mb = {mem_mb} MB",
                        f"错误日志：{err_sample}",
                    ],
                    impact="demo-app 核心服务不可用，所有下游依赖请求失败。",
                    confidence=0.95,
                    recommended_action="restart_service",
                    action_params={"target": "demo-app"},
                    risk_level=RiskLevel.L2,
                    reasoning_summary=(
                        "健康探测与 Prometheus 指标同时确认服务不可用且堆内存飙高，日志命中 MemoryError；"
                        "匹配 SOP [rb-service-down]，执行 L2 白名单优雅重启动作并自动验证恢复。"
                    ),
                    engine=engine_label,
                ),
                trace,
            )

        if (
            "disk_log_bloat" in active_faults
            or disk_info.get("total_log_mb", 0) > 20
            or metrics.get("demo_app_log_disk_usage_mb", 0) > 20
            or alertname == "DemoAppLogDiskHigh"
        ):
            if not disk_info:
                disk_info = await run_probe("inspect_disk_and_logs", {"service": service})
            total_mb = disk_info.get("total_log_mb", metrics.get("demo_app_log_disk_usage_mb", 0))
            top_names = ", ".join(
                f"{f['name']}({f['size_mb']}MB)" for f in disk_info.get("top_files", [])[:3]
            )
            return (
                RCAResult(
                    root_cause=f"受控日志目录调试日志未轮转导致空间暴涨至 {total_mb} MB，存在磁盘写满风险",
                    evidence=[
                        f"目录扫描：受控目录 {disk_info.get('safe_log_dir')} 存在 {disk_info.get('file_count')} 个日志文件，总计 {total_mb} MB",
                        f"Top 大文件：{top_names or 'expired_debug_trace_*.log'}",
                        f"实时指标：demo_app_log_disk_usage_mb = {metrics.get('demo_app_log_disk_usage_mb', total_mb)} MB (>30MB 阈值)",
                    ],
                    impact="若不及时清理将导致磁盘空间耗尽，进而引发业务写失败。",
                    confidence=0.94,
                    recommended_action="clean_expired_logs",
                    action_params={"target": "demo-app"},
                    risk_level=RiskLevel.L2,
                    reasoning_summary=(
                        "扫描受控白名单日志目录定位到超大过期调试日志，匹配 SOP [rb-disk-log-bloat]；"
                        "执行 L2 安全清理动作释放磁盘空间并二次复核水位。"
                    ),
                    engine=engine_label,
                ),
                trace,
            )

        if (
            "upstream_latency" in active_faults
            or metrics.get("demo_app_upstream_5xx_rate", 0) > 0.15
            or metrics.get("demo_app_request_latency_seconds", 0) > 1.5
            or alertname == "DemoAppUpstreamSlow5xx"
        ):
            lat = metrics.get("demo_app_request_latency_seconds", 4.35)
            rate_5xx = round(metrics.get("demo_app_upstream_5xx_rate", 0.44) * 100, 1)
            gw_log = next(
                (ln for ln in reversed(log_lines) if "502" in ln or "upstream" in ln.lower()),
                "demo-nginx: upstream timed out status=502",
            )
            app_log = next(
                (ln for ln in reversed(log_lines) if "DBConnectionPool" in ln or "pool" in ln.lower()),
                "order-service: DBConnectionPoolExhausted 64/64 blocked",
            )
            return (
                RCAResult(
                    root_cause=f"跨组件定位：Nginx 502 为表象，真实根因为上游 demo-app 数据库连接池耗尽阻塞导致 P95 延迟飙升至 {lat}s",
                    evidence=[
                        f"网关日志表象：{gw_log}",
                        f"上游应用根因：{app_log}",
                        f"实时指标：P95 延迟 = {lat}s，上游 5xx 错误率 = {rate_5xx}%",
                    ],
                    impact="经由网关访问订单接口的用户大量遭遇 502 超时与慢响应。",
                    confidence=0.93,
                    recommended_action="clear_upstream_fault",
                    action_params={"target": "demo-app"},
                    risk_level=RiskLevel.L2,
                    reasoning_summary=(
                        "联合分析 Nginx 网关日志与后端 demo-app 运行日志，排除了 Nginx 自身故障，"
                        "精准定位为上游连接池锁阻塞；执行 L2 动作释放阻塞连接池并验证延迟恢复。"
                    ),
                    engine=engine_label,
                ),
                trace,
            )

        rb_title = matched_runbooks[0]["title"] if matched_runbooks else "通用只读观察"
        return (
            RCAResult(
                root_cause=f"告警风暴或瞬时抖动（{alertname}），经实时探活确认核心业务当前处于健康状态",
                evidence=[
                    f"健康探测：GET /health 返回 HTTP {health.get('health_http_code')}，版本 {health.get('version')}",
                    f"实时指标：demo_app_up = {metrics.get('demo_app_up', 1.0)}，错误率 = {metrics.get('demo_app_error_rate_ratio', 0.0)}",
                    f"告警收敛：当前事件累计合并告警 {incident.get('alert_count', 1)} 条（抑制重复 {incident.get('suppressed_count', 0)} 条）",
                ],
                impact="当前无实质性业务不可用，核心风险为告警噪音干扰值班效率。",
                confidence=0.89,
                recommended_action="observe_only",
                action_params={"target": service},
                risk_level=RiskLevel.L1,
                reasoning_summary=f"已完成实时指标与健康核验，服务状态正常；参考 [{rb_title}] 采取 L1 只读观察策略。",
                engine=engine_label,
            ),
            trace,
        )
