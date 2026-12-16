"""Strictly READ-ONLY diagnostic tools exposed to the AI RCA Agent.

Supports both:
- Configuration-driven CMDB services in Docker mode (e.g. MiniShop Spring Boot / Nginx / MySQL)
- Simulated target_app in local development/test mode
"""

from __future__ import annotations

import asyncio
import re
import shutil
import time
from typing import Any

import httpx

from app.config import Settings, get_settings
from app.core.service_registry import ServiceRegistry, get_service_registry

READONLY_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "check_service_health",
            "description": "探测目标服务的健康检查端点/TCP端口、运行状态、容器退出码/OOM标志及响应延迟（只读）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {
                        "type": "string",
                        "description": "服务名称，例如 minishop-backend、minishop-web、minishop-mysql 或 demo-app",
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
            "description": "查询 Prometheus 黑盒探针存活状态(probe_success)、接口耗时(probe_duration_seconds)与受控磁盘占用等实时指标（只读）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "metric_query": {
                        "type": "string",
                        "description": "要查询的指标名或 PromQL，留空则返回全部接入服务的实时健康快照",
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
            "description": "读取目标容器/服务最近的运行与错误日志（如 Spring Boot Java 异常、Nginx 5xx、MySQL 错误日志）（只读）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "服务或容器名称"},
                    "lines": {"type": "integer", "description": "返回日志行数，默认 30"},
                    "keyword": {"type": "string", "description": "可选过滤关键字，如 ERROR / Exception / 502"},
                },
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_disk_and_logs",
            "description": "扫描受控日志目录文件占用情况与宿主机磁盘剩余空间，定位超大过期日志文件（只读）。",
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
            "description": "查询目标服务的当前运行镜像版本、创建时间、重启次数或发布变更记录（只读）。",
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
    """Executes read-only diagnostic probes against CMDB services, Prometheus, Docker, and disk."""

    def __init__(
        self,
        settings: Settings | None = None,
        registry: ServiceRegistry | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.registry = registry or get_service_registry()

    def _is_cmdb_docker_service(self, service: str) -> dict[str, Any] | None:
        if self.settings.aegis_runtime_mode != "docker":
            return None
        return self.registry.get_service(service)

    async def execute(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> tuple[dict[str, Any], str, int]:
        start = time.perf_counter()
        default_svc = (
            (self.registry.primary_api_service() or {}).get("name", "demo-app")
            if self.settings.aegis_runtime_mode == "docker"
            else "demo-app"
        )
        service = str(arguments.get("service") or default_svc)

        try:
            if tool_name == "check_service_health":
                data = await self.check_service_health(service)
                cstate = data.get("container_state") or {}
                if cstate:
                    summary = (
                        f"service={service}, healthy={data.get('healthy')}, "
                        f"container={cstate.get('status')}(exit={cstate.get('exit_code')}, oom={cstate.get('oom_killed')}), "
                        f"probe={data.get('probe_detail', data.get('health_http_code'))}, "
                        f"latency={data.get('latency_ms', '-')}ms"
                    )
                else:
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
                probes = data.get("cmdb_probes")
                if probes:
                    parts = [
                        f"{k}={'UP' if v.get('up') else 'DOWN'}({v.get('duration_ms', '-')}ms)"
                        for k, v in probes.items()
                    ]
                    summary = (
                        f"来源={data.get('source')}; "
                        + ", ".join(parts)
                        + f"; log_disk={data.get('safe_log_disk_mb', 0)}MB"
                    )
                else:
                    m = data.get("metrics", {})
                    summary = (
                        f"来源={data.get('source')}; up={m.get('demo_app_up')}, "
                        f"mem={m.get('demo_app_memory_usage_mb')}MB, "
                        f"disk={m.get('demo_app_log_disk_usage_mb')}MB, "
                        f"latency={m.get('demo_app_request_latency_seconds')}s"
                    )
            elif tool_name == "fetch_service_logs":
                lines = int(arguments.get("lines") or 30)
                keyword = str(arguments.get("keyword") or "")
                data = await self.fetch_service_logs(service, lines=lines, keyword=keyword)
                log_lines = data.get("lines", [])
                err_count = sum(
                    1
                    for line in log_lines
                    if any(
                        tag in line
                        for tag in ("ERROR", "CRITICAL", "Exception", "502", "MemoryError", "TypeError", "SIGTERM", "Shutdown")
                    )
                )
                summary = f"拉取 {service} 日志 {len(log_lines)} 行，其中异常/关闭相关日志 {err_count} 行"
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
                    f"当前版本/镜像={data.get('current_version')}，"
                    f"状态={latest.get('status', 'unknown')}，重启次数={data.get('restart_count', 0)}"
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
        cmdb_svc = self._is_cmdb_docker_service(service)
        if cmdb_svc is not None:
            return await self._probe_cmdb_service(cmdb_svc)

        # Fallback: local simulated target_app
        base = self.settings.target_app_url.rstrip("/")
        async with httpx.AsyncClient(timeout=5.0) as client:
            health_code = 0
            health_err = ""
            try:
                h_resp = await client.get(f"{base}/health")
                health_code = h_resp.status_code
            except Exception as exc:
                health_code = 599
                health_err = str(exc)

            status_resp = await client.get(f"{base}/internal/status")
            status_resp.raise_for_status()
            status_data = status_resp.json()

        return {
            "service": service,
            "health_http_code": health_code,
            "health_error": health_err,
            **status_data,
        }

    async def _probe_cmdb_service(self, svc: dict[str, Any]) -> dict[str, Any]:
        name = str(svc["name"])
        container_name = str(svc.get("container") or name)
        role = str(svc.get("role", "stateless_app"))
        probe_type = str(svc.get("probe_type", "http"))

        cstate = await asyncio.to_thread(self._inspect_docker_container, container_name)
        healthy = False
        http_code = 0
        latency_ms = 0.0
        probe_detail = ""
        t0 = time.perf_counter()

        if probe_type == "tcp":
            host = str(svc.get("host") or container_name)
            port = int(svc.get("port") or 3306)
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3.0)
                writer.close()
                await writer.wait_closed()
                healthy = True
                probe_detail = f"TCP {host}:{port} OPEN"
            except Exception as exc:
                healthy = False
                probe_detail = f"TCP {host}:{port} FAILED ({type(exc).__name__})"
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        else:
            url = str(svc.get("health_url") or f"http://{container_name}:{svc.get('port', 8080)}/")
            expect_kw = str(svc.get("expect_keyword") or "")
            try:
                async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
                    resp = await client.get(url)
                    http_code = resp.status_code
                    body_ok = (not expect_kw) or (expect_kw in resp.text)
                    healthy = http_code == 200 and body_ok
                    probe_detail = (
                        f"HTTP {http_code} ({'keyword OK' if body_ok else 'keyword mismatch'})"
                    )
            except Exception as exc:
                http_code = 599
                healthy = False
                probe_detail = f"HTTP UNREACHABLE ({type(exc).__name__})"
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        upstream_info: dict[str, Any] | None = None
        upstream_name = str(svc.get("upstream") or "")
        if upstream_name:
            up_svc = self.registry.get_service(upstream_name)
            if up_svc:
                up_cstate = await asyncio.to_thread(
                    self._inspect_docker_container, str(up_svc.get("container") or upstream_name)
                )
                upstream_info = {
                    "service": upstream_name,
                    "role": up_svc.get("role"),
                    "container_status": up_cstate.get("status"),
                }

        return {
            "service": name,
            "role": role,
            "healthy": healthy,
            "health_http_code": http_code,
            "latency_ms": latency_ms,
            "request_latency_seconds": round(latency_ms / 1000.0, 3),
            "probe_detail": probe_detail,
            "container_state": cstate,
            "upstream": upstream_info,
        }

    async def query_prometheus_metrics(
        self, metric_query: str = "", service: str = "demo-app"
    ) -> dict[str, Any]:
        """Query Prometheus API for CMDB Blackbox probes in docker mode, or target_app /metrics in local mode."""
        if self.settings.aegis_runtime_mode == "docker":
            prom_base = self.settings.prometheus_url.rstrip("/")
            cmdb_probes: dict[str, dict[str, Any]] = {}
            source = "prometheus_api"
            try:
                async with httpx.AsyncClient(timeout=4.0) as client:
                    r_up = await client.get(f"{prom_base}/api/v1/query", params={"query": "probe_success"})
                    r_dur = await client.get(
                        f"{prom_base}/api/v1/query", params={"query": "probe_duration_seconds"}
                    )
                    if r_up.status_code == 200:
                        for item in r_up.json().get("data", {}).get("result", []):
                            svc_name = item.get("metric", {}).get("service", "unknown")
                            val = float(item.get("value", [0, 0])[1])
                            cmdb_probes.setdefault(svc_name, {})["up"] = val == 1.0
                    if r_dur.status_code == 200:
                        for item in r_dur.json().get("data", {}).get("result", []):
                            svc_name = item.get("metric", {}).get("service", "unknown")
                            val = float(item.get("value", [0, 0])[1])
                            cmdb_probes.setdefault(svc_name, {})["duration_ms"] = round(val * 1000.0, 1)
            except Exception:
                source = "direct_probe_fallback"

            disk_info = await self.inspect_disk_and_logs(service)
            return {
                "source": source,
                "service": service,
                "query": metric_query or "cmdb_blackbox_snapshot",
                "cmdb_probes": cmdb_probes,
                "safe_log_disk_mb": disk_info.get("total_log_mb", 0.0),
            }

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
        self, service: str = "demo-app", lines: int = 30, keyword: str = ""
    ) -> dict[str, Any]:
        cmdb_svc = self._is_cmdb_docker_service(service)
        if cmdb_svc is not None:
            cname = str(cmdb_svc.get("container") or service)
            raw_lines = await asyncio.to_thread(
                self._read_docker_logs, cname, min(max(lines, 5), 100)
            )
            if keyword:
                kw = keyword.lower()
                raw_lines = [ln for ln in raw_lines if kw in ln.lower()]
            return {"service": service, "container": cname, "count": len(raw_lines), "lines": raw_lines}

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
        cmdb_svc = self._is_cmdb_docker_service(service)
        if cmdb_svc is not None:
            cname = str(cmdb_svc.get("container") or service)
            cstate = await asyncio.to_thread(self._inspect_docker_container, cname)
            return {
                "service": service,
                "current_version": cstate.get("image", "unknown"),
                "restart_count": cstate.get("restart_count", 0),
                "deployments": [
                    {
                        "version": cstate.get("image", "unknown"),
                        "deployed_at": cstate.get("started_at", ""),
                        "status": cstate.get("status", "unknown"),
                        "changelog": f"Container {cname} (role={cmdb_svc.get('role')})",
                    }
                ],
            }

        base = self.settings.target_app_url.rstrip("/")
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{base}/internal/status")
            resp.raise_for_status()
            data = resp.json()
        return {
            "service": service,
            "current_version": data.get("version", "unknown"),
            "restart_count": data.get("restart_count", 0),
            "deployments": data.get("recent_deployments", []),
        }

    @staticmethod
    def _inspect_docker_container(container_name: str) -> dict[str, Any]:
        try:
            import docker

            client = docker.from_env()
            c = client.containers.get(container_name)
            state = c.attrs.get("State", {})
            tags = c.image.tags if c.image else []
            return {
                "name": c.name,
                "status": c.status,
                "running": bool(state.get("Running", False)),
                "exit_code": state.get("ExitCode", 0),
                "oom_killed": bool(state.get("OOMKilled", False)),
                "started_at": state.get("StartedAt", ""),
                "finished_at": state.get("FinishedAt", ""),
                "restart_count": c.attrs.get("RestartCount", 0),
                "image": tags[0] if tags else str(c.attrs.get("Config", {}).get("Image", "unknown")),
            }
        except Exception as exc:
            return {"name": container_name, "status": "not_found", "error": str(exc)}

    @staticmethod
    def _read_docker_logs(container_name: str, tail: int = 30) -> list[str]:
        try:
            import docker

            client = docker.from_env()
            c = client.containers.get(container_name)
            raw = c.logs(tail=tail, timestamps=True).decode("utf-8", errors="replace")
            return [ln for ln in raw.splitlines() if ln.strip()][-tail:]
        except Exception as exc:
            return [f"[log-reader-error] {exc}"]
