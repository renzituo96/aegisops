#!/usr/bin/env python3
"""AegisOps 独立故障演练与面试演示脚本（仅依赖 Python 3 标准库，与生产大屏完全解耦）。

使用示例：
  python scripts/drill.py status
  python scripts/drill.py backend-down
  python scripts/drill.py mysql-down
  python scripts/drill.py disk-bloat --instant
  python scripts/drill.py alert-storm
  python scripts/drill.py approve 1
  python scripts/drill.py reset --clear-db

可通过环境变量 AEGIS_URL 或 --url 指定远程 AegisOps 控制台地址，例如：
  python scripts/drill.py status --url http://<SERVER_IP>:8000
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SCENARIO_ALIASES: dict[str, tuple[str, str]] = {
    "backend-down": (
        "minishop_backend_down",
        "停止真实 minishop-backend 容器（触发 L2 AI 诊断 -> Docker 自动拉起 -> 接口验活）",
    ),
    "web-down": (
        "minishop_web_down",
        "停止真实 minishop-web 网关容器（触发 L2 AI 诊断 -> Nginx 自动拉起 -> 首页验活）",
    ),
    "mysql-down": (
        "minishop_mysql_down",
        "停止真实 minishop-mysql 有状态数据库（触发 L3 高危策略护栏拦截，等待人工审批）",
    ),
    "disk-bloat": (
        "disk_log_bloat",
        "在受控日志白名单目录生成 ~48MB 过期调试日志（触发 L2 磁盘水位告警与安全清理）",
    ),
    "alert-storm": (
        "alert_storm",
        "突发注入 20 条重复与衍生告警（验证指纹收敛与 95% 告警风暴降噪能力）",
    ),
}

LOCAL_DEV_SCENARIOS = {
    "service_crash",
    "disk_log_bloat",
    "upstream_latency",
    "bad_release",
    "minishop_backend_down",
    "minishop_web_down",
    "minishop_mysql_down",
    "alert_storm",
}


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: int = 120,
    use_proxy: bool = False,
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = (
        urllib.request.build_opener()
        if use_proxy
        else urllib.request.build_opener(urllib.request.ProxyHandler({}))
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            detail = json.loads(body).get("detail", body)
        except Exception:
            detail = body
        raise SystemExit(f"[ERROR] HTTP {exc.code} -> {detail}") from None
    except urllib.error.URLError as exc:
        raise SystemExit(f"[ERROR] 无法连接 AegisOps ({url}): {exc.reason}") from None


def cmd_list(_args: argparse.Namespace) -> None:
    print("可用故障演练场景（均操作真实受管容器或受控目录，不会影响前端生产大屏）：\n")
    for alias, (api_name, desc) in SCENARIO_ALIASES.items():
        print(f"  {alias:<14} ({api_name:<22})  {desc}")
    print("\n通用辅助命令：")
    print("  status         查看运行模式、CMDB 纳管服务健康状态、MTTR 统计与待审批工单")
    print("  approve <ID>   通过指定的 L3 高危审批工单并执行恢复")
    print("  reject  <ID>   驳回指定的 L3 高危审批工单")
    print("  reset          拉起所有已纳管容器并清理过期演练日志（加 --clear-db 可清空历史记录）")


def cmd_status(args: argparse.Namespace) -> None:
    base = args.url.rstrip("/")
    info = _http_json(f"{base}/api/v1/system/info", use_proxy=args.use_proxy)
    services = _http_json(f"{base}/api/v1/services", use_proxy=args.use_proxy)
    metrics = _http_json(f"{base}/api/v1/dashboard/metrics", use_proxy=args.use_proxy)
    pending = _http_json(f"{base}/api/v1/approvals/pending", use_proxy=args.use_proxy)

    print(f"=== AegisOps 控制台状态 ({base}) ===")
    print(
        f"运行模式: {info.get('runtime_mode')} | 推理引擎: {info.get('llm_model')} "
        f"({info.get('llm_mode_effective')})"
    )
    print(
        f"事件汇总: 原始告警 {metrics.get('total_alerts_received', 0)} -> "
        f"收敛事件 {metrics.get('total_incidents', 0)} "
        f"(降噪率 {metrics.get('noise_reduction_rate', 0)}%) | "
        f"自愈率 {metrics.get('auto_remediation_rate', 0)}% | "
        f"平均 MTTR {metrics.get('avg_mttr_seconds', 0)}s"
    )

    print("\n[CMDB 纳管服务]")
    for svc in services.get("items", []):
        lh = svc.get("live_health") or {}
        state = "UP" if lh.get("healthy", True) else "DOWN"
        lat = f"{lh.get('latency_ms', '-')}ms" if lh else "-"
        role = svc.get("role", "-")
        guard = "L3审批" if role == "stateful_db" else "L2自愈"
        print(
            f"  - {svc['name']:<20} [{state:<4}] role={role:<13} ({guard}) "
            f"lat={lat:<8} target={svc.get('health_url') or (str(svc.get('host', svc['name'])) + ':' + str(svc.get('port', '')))}"
        )

    items = pending.get("items", [])
    if items:
        print(f"\n[待处理 L3 高危审批 ({len(items)})]")
        for ap in items:
            print(
                f"  - Action #{ap['id']} (Incident #{ap['incident_id']}) "
                f"action={ap['action_id']} params={ap.get('action_params')}"
            )
    else:
        print("\n[待处理 L3 高危审批] 无")


def cmd_trigger(args: argparse.Namespace, scenario_key: str) -> None:
    base = args.url.rstrip("/")
    if scenario_key in SCENARIO_ALIASES:
        api_scenario, desc = SCENARIO_ALIASES[scenario_key]
    elif scenario_key in LOCAL_DEV_SCENARIOS:
        api_scenario, desc = scenario_key, f"直接触发场景 {scenario_key}"
    else:
        raise SystemExit(
            f"[ERROR] 未知演练场景 '{scenario_key}'。请运行 `python scripts/drill.py list` 查看支持列表。"
        )

    instant = bool(args.instant or api_scenario == "alert_storm")
    mode_label = "立即 Webhook 同步触发 (快速演示)" if instant else "真实 Prometheus/Blackbox 探测链路"
    print(f"[DRILL] 场景: {api_scenario}")
    print(f"[DRILL] 说明: {desc}")
    print(f"[DRILL] 模式: {mode_label}")
    print(f"[DRILL] 目标: {base}/api/v1/chaos/trigger\n")

    res = _http_json(
        f"{base}/api/v1/chaos/trigger",
        method="POST",
        payload={"scenario": api_scenario, "trigger_alert": instant},
        use_proxy=args.use_proxy,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if not instant:
        print("\n提示: 故障已注入，请观察 AegisOps 生产大屏约 15~45 秒查看自动检测 -> AI 根因诊断 -> 自愈/L3 审批全过程。")


def cmd_approval(args: argparse.Namespace, *, approved: bool) -> None:
    base = args.url.rstrip("/")
    verb = "批准" if approved else "驳回"
    res = _http_json(
        f"{base}/api/v1/approvals/{args.action_id}/decision",
        method="POST",
        payload={
            "approved": approved,
            "operator": args.operator,
            "comment": args.comment or f"CLI {verb}操作",
        },
        use_proxy=args.use_proxy,
    )
    inc = res.get("incident", {})
    print(
        f"[OK] 已{verb} Action #{args.action_id} -> "
        f"Incident #{inc.get('id')} 状态: {inc.get('status')} (MTTR: {inc.get('mttr_seconds')}s)"
    )


def cmd_reset(args: argparse.Namespace) -> None:
    base = args.url.rstrip("/")
    qs = urllib.parse.urlencode({"clear_db": "true" if args.clear_db else "false"})
    res = _http_json(
        f"{base}/api/v1/chaos/reset?{qs}",
        method="POST",
        use_proxy=args.use_proxy,
    )
    print("[OK] 演练环境已复位:")
    print(json.dumps(res, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    default_url = os.environ.get("AEGIS_URL", "http://127.0.0.1:8000")
    parser = argparse.ArgumentParser(
        prog="drill.py",
        description="AegisOps 独立命令行故障演练工具（用于运维验证与面试现场演示）",
    )
    parser.add_argument(
        "--url",
        default=default_url,
        help=f"AegisOps 控制台地址（默认读取环境变量 AEGIS_URL 或 {default_url}）",
    )
    parser.add_argument(
        "--use-proxy",
        action="store_true",
        help="允许使用系统 HTTP 代理（默认直连服务器 IP / localhost，避免代理干扰）",
    )

    # Allow --url / --use-proxy either before or after the subcommand
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--url", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument(
        "--use-proxy", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS
    )

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", parents=[common], help="列出所有可用演练场景")
    sub.add_parser("status", parents=[common], help="查看平台状态、CMDB 服务健康与待审批工单")

    # Friendly top-level scenario shortcuts
    for alias, (_, desc) in SCENARIO_ALIASES.items():
        p = sub.add_parser(alias, parents=[common], help=desc)
        p.add_argument(
            "--instant",
            action="store_true",
            help="跳过等待 Prometheus 周期，立即以 Webhook 同步触发 AI 闭环（适合快速演示）",
        )

    p_trig = sub.add_parser("trigger", parents=[common], help="按原始场景名触发演练")
    p_trig.add_argument("scenario", help="场景名称，例如 minishop_backend_down / service_crash")
    p_trig.add_argument("--instant", action="store_true", help="立即以 Webhook 同步触发")

    for cmd_name, help_text in [("approve", "审批通过 L3 工单"), ("reject", "驳回 L3 工单")]:
        p_ap = sub.add_parser(cmd_name, parents=[common], help=help_text)
        p_ap.add_argument("action_id", type=int, help="待审批动作 ID（可通过 status 查看）")
        p_ap.add_argument("--operator", default="sre-cli", help="审批人标识")
        p_ap.add_argument("--comment", default="", help="审批备注")

    p_rst = sub.add_parser("reset", parents=[common], help="拉起全部受管容器并清理演练日志")
    p_rst.add_argument(
        "--clear-db",
        action="store_true",
        help="同时清空 SQLite 演练事件与审计历史（谨慎使用）",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "list":
        cmd_list(args)
    elif args.command == "status":
        cmd_status(args)
    elif args.command in SCENARIO_ALIASES:
        cmd_trigger(args, args.command)
    elif args.command == "trigger":
        cmd_trigger(args, args.scenario)
    elif args.command == "approve":
        cmd_approval(args, approved=True)
    elif args.command == "reject":
        cmd_approval(args, approved=False)
    elif args.command == "reset":
        cmd_reset(args)


if __name__ == "__main__":
    main(sys.argv[1:])
