"""Strictly READ-ONLY diagnostic tools exposed to the AI RCA Agent.

Security Principle:
The RCA Agent is NEVER granted write/shell tools. It can only inspect metrics,
health probes, logs, controlled disk usage, and deployment changelogs.
"""

from __future__ import annotations

import re
import shutil
import time
from typing import Any

import httpx

from app.config import Settings, get_settings

# OpenAI Tool / Function Calling Schemas
READONLY_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "check_service_health",
            "description": "探测目标服务的健康检查端点、运行状态、当前版本、内存占用和活跃故障标志（只读）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {
                        "type": "string",
                        "description": "服务名称，例如 demo-app 或 demo-nginx",
                    }
                },
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_prometheus_metrics",
            "description": "查询 Prometheus 或目标服务 /metrics 暴露的关键运维指标，如可用性、内存、延迟、5xx错误率、日志磁盘占用（只读）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "metric_query": {
                        "type": "string",
                        "description": "要查询的指标名或 PromQL，留空则返回核心指标快照",
                    },
                    "service": {
                        "type": "string",
                        "description": "目标服务名称",
                    },
                },
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fetch_service_logs",
            "description": "读取目标服务或网关最近的错误与运行日志，用于定位报错堆栈与跨组件关联（只读）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "服务名称"},
                    "lines": {"type": "integer", "description": "返回日志行数，默认 25"},
                    "keyword": {"type": "string", "description": "可选过滤关键字，如 ERROR / 502 / Memory"},
                },
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_disk_and_logs",
            "description": "扫描受控日志目录文件占用情况与磁盘剩余空间，定位超大过期日志文件（只读）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "服务名称"},
                },
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_recent_deployments",
            "description": "查询目标服务最近的发布变更记录（版本号、发布时间、变更说明），用于排查发布引发的故障（只读）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "服务名称"},
                },
                "required": ["service"],
            },
        },
    },
]


class DiagnosticToolkit:
    """Executes read-only diagnostic probes against Prometheus, target_app, and local disk/Docker."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    async def execute(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> tuple[dict[str, Any], str, int]:
        start = time.perf_counter()
        service = str(arguments.get("service") or "demo-app")
        try:
            if tool_name == "check_service_health":
                data = await self.check_service_health(service)
                summary = (
                    f"健康={data.get('healthy')}, 版本={data.get('version')}, "
                    f"内存={data.get('memory_usage_mb')}MB, 延迟={data.get('request_latency_seconds')}s, "
                    f"错误率={data.get('error_rate_ratio')}"
                )
            elif tool_name == "query_prometheus_metrics":
                data = await self.query_prometheus_metrics(
                    metric_query=str(arguments.get("metric_query", "")),
                    service=service,
                )
                m = data.get("metrics", {})
                summary = (
                    f"来源={data.get('source')}; up={m.get('demo_app_up')}, "
                    f"mem={m.get('demo_app_memory_usage_mb')}MB, "
                    f"disk={m.get('demo_app_log_disk_usage_mb')}MB, "
                    f"latency={m.get('demo_app_request_latency_seconds')}s, "
                    f"upstream5xx={m.get('demo_app_upstream_5xx_rate')}, "
                    f"releaseErr={m.get('demo_app_release_error_rate')}"
                )
            elif tool_name == "fetch_service_logs":
                lines = int(arguments.get("lines") or 25)
                keyword = str(arguments.get("keyword") or "")
                data = await self.fetch_service_logs(service, lines=lines, keyword=keyword)
                err_count = sum(
                    1
                    for line in data.get("lines", [])
                    if any(tag in line for tag in ("ERROR", "CRITICAL", "502", "MemoryError", "TypeError"))
                )
                summary = f"拉取日志 {len(data.get('lines', []))} 行，其中异常/错误日志 {err_count} 行"
            elif tool_name == "inspect_disk_and_logs":
                data = await self.inspect_disk_and_logs(service)
                summary = (
                    f"受控日志目录共 {data.get('file_count')} 个文件，总计 {data.get('total_log_mb')} MB "
                    f"(磁盘可用 {data.get('disk_free_gb')} GB)"
                )
            elif tool_name == "get_recent_deployments":
                data = await self.get_recent_deployments(service)
                latest = data["deployments"][-1] if data.get("deployments") else {}
                summary = (
                    f"当前版本={data.get('current_version')}，最近变更={latest.get('version', 'unknown')} "
                    f"({latest.get('status', 'unknown')})"
                )
            else:
                data = {"error": f"Blocked unknown or non-readonly tool: {tool_name}"}
                summary = f"拒绝非法工具调用: {tool_name}"
        except Exception as exc:
            data = {"error": str(exc), "service": service}
            summary = f"工具执行异常: {exc}"

        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return data, summary, elapsed_ms

    async def check_service_health(self, service: str = "demo-app") -> dict[str, Any]:
        base = self.settings.target_app_url.rstrip("/")
        async with httpx.AsyncClient(timeout=5.0) as client:
            health_code = 0
            try:
                h_resp = await client.get(f"{base}/health")
                health_code = h_resp.status_code
            except Exception as exc:
                health_code = 599
                health_err = str(exc)
            else:
                health_err = ""

            status_resp = await client.get(f"{base}/internal/status")
            status_resp.raise_for_status()
            status_data = status_resp.json()

        result = {
            "service": service,
            "health_http_code": health_code,
            "health_error": health_err,
            **status_data,
        }
        if self.settings.aegis_runtime_mode == "docker":
            result["container_state"] = self._inspect_docker_container(service)
        return result

    async def query_prometheus_metrics(
        self, metric_query: str = "", service: str = "demo-app"
    ) -> dict[str, Any]:
        """Try Prometheus API first; gracefully fall back to direct /metrics scraping."""
        prom_base = self.settings.prometheus_url.rstrip("/")
        if metric_query and self.settings.aegis_runtime_mode == "docker":
            try:
                async with httpx.AsyncClient(timeout=3.0) as client:
                    resp = await client.get(
                        f"{prom_base}/api/v1/query", params={"query": metric_query}
                    )
                    if resp.status_code == 200:
                        payload = resp.json()
                        if payload.get("status") == "success":
                            return {
                                "source": "prometheus_api",
                                "query": metric_query,
                                "result": payload.get("data", {}).get("result", []),
                                "metrics": await self._scrape_target_metrics(),
                            }
            except Exception:
                pass

        metrics_map = await self._scrape_target_metrics()
        return {
            "source": "target_metrics_endpoint",
            "service": service,
            "query": metric_query or "core_snapshot",
            "metrics": metrics_map,
        }

    async def _scrape_target_metrics(self) -> dict[str, float]:
        base = self.settings.target_app_url.rstrip("/")
        interesting = (
            "demo_app_up",
            "demo_app_error_rate_ratio",
            "demo_app_request_latency_seconds",
            "demo_app_memory_usage_mb",
            "demo_app_log_disk_usage_mb",
            "demo_app_upstream_5xx_rate",
            "demo_app_release_error_rate",
        )
        parsed: dict[str, float] = {}
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{base}/metrics")
            resp.raise_for_status()
            for line in resp.text.splitlines():
                if not line or line.startswith("#"):
                    continue
                for name in interesting:
                    if line.startswith(name + " "):
                        match = re.search(r"\s([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)$", line.strip())
                        if match:
                            parsed[name] = round(float(match.group(1)), 4)
        return parsed

    async def fetch_service_logs(
        self, service: str = "demo-app", lines: int = 25, keyword: str = ""
    ) -> dict[str, Any]:
        base = self.settings.target_app_url.rstrip("/")
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                f"{base}/internal/logs",
                params={"lines": min(max(lines, 5), 100), "keyword": keyword},
            )
            resp.raise_for_status()
            return resp.json()

    async def inspect_disk_and_logs(self, service: str = "demo-app") -> dict[str, Any]:
        log_dir = self.settings.safe_log_path
        log_dir.mkdir(parents=True, exist_ok=True)
        files = []
        total_bytes = 0
        for p in sorted(log_dir.glob("*.log")):
            if p.is_file():
                sz = p.stat().st_size
                total_bytes += sz
                files.append({"name": p.name, "size_mb": round(sz / (1024 * 1024), 2)})
        files.sort(key=lambda f: f["size_mb"], reverse=True)
        usage = shutil.disk_usage(log_dir)
        return {
            "service": service,
            "safe_log_dir": str(log_dir),
            "file_count": len(files),
            "total_log_mb": round(total_bytes / (1024 * 1024), 2),
            "top_files": files[:10],
            "disk_free_gb": round(usage.free / (1024**3), 2),
            "disk_used_percent": round((usage.used / usage.total) * 100.0, 1),
        }

    async def get_recent_deployments(self, service: str = "demo-app") -> dict[str, Any]:
        base = self.settings.target_app_url.rstrip("/")
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{base}/internal/status")
            resp.raise_for_status()
            data = resp.json()
        return {
            "service": service,
            "current_version": data.get("version", "unknown"),
            "deployments": data.get("recent_deployments", []),
        }

    @staticmethod
    def _inspect_docker_container(service: str) -> dict[str, Any]:
        try:
            import docker

            client = docker.from_env()
            name = service if service.startswith("aegis-") else f"aegis-{service}"
            container = client.containers.get(name)
            return {
                "name": container.name,
                "status": container.status,
                "restart_count": container.attrs.get("RestartCount", 0),
            }
        except Exception as exc:
            return {"available": False, "note": str(exc)}
