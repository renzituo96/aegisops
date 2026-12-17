"""Live telemetry ring-buffer and CMDB container/service health collector for the NOC Big Screen."""

from __future__ import annotations

import asyncio
import os
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import httpx

from app.config import Settings, get_settings
from app.core.service_registry import ServiceRegistry, get_service_registry


class TelemetryCollector:
    """Samples onboarded CMDB services (or local target_app) & Docker stats into a fast ring buffer."""

    def __init__(
        self,
        settings: Settings | None = None,
        registry: ServiceRegistry | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.registry = registry or get_service_registry()
        self._series: deque[dict[str, Any]] = deque(maxlen=24)
        self._containers: list[dict[str, Any]] = []
        self._services_health: dict[str, dict[str, Any]] = {}
        self._host_mem: dict[str, Any] = {
            "total_mb": 0.0,
            "available_mb": 0.0,
            "swap_used_pct": 0.0,
        }
        self._prom_targets_up: int = 0
        self._prom_targets_total: int = 0
        self._last_container_ts: float = 0.0
        self._last_target_status: dict[str, Any] = {"reachable": False}

    @property
    def has_data(self) -> bool:
        return len(self._series) > 0 and len(self._containers) > 0

    def invalidate_container_cache(self) -> None:
        self._last_container_ts = 0.0

    async def sample_once(self, *, include_containers: bool = True) -> dict[str, Any]:
        """Collect one live telemetry point from CMDB services (docker) or target_app (local)."""
        now_label = datetime.now(timezone.utc).strftime("%H:%M:%S")
        disk_mb = self._measure_safe_log_disk_mb()

        if self.settings.aegis_runtime_mode == "docker" and self.registry.services:
            svc_map = await self._probe_all_cmdb_services()
            self._services_health = svc_map
            primary = self.registry.primary_api_service()
            p_name = primary["name"] if primary else ""
            p_stat = svc_map.get(p_name, {})

            any_down = any(not v.get("healthy", False) for v in svc_map.values())
            down_names = [k for k, v in svc_map.items() if not v.get("healthy", False)]
            latency_ms = round(float(p_stat.get("latency_ms", 0.0)), 1)
            error_pct = 100.0 if not p_stat.get("healthy", True) else (50.0 if any_down else 0.0)

            self._last_target_status = {
                "reachable": not any_down,
                "healthy": not any_down,
                "version": self.registry.project.get("name", "MiniShop"),
                "request_latency_seconds": round(latency_ms / 1000.0, 3),
                "error_rate_ratio": round(error_pct / 100.0, 2),
                "log_disk_usage_mb": disk_mb,
                "active_faults": down_names + (["disk_log_bloat"] if disk_mb > 30 else []),
            }
            point = {
                "ts": now_label,
                "latency_ms": latency_ms,
                "error_pct": error_pct,
                "disk_mb": disk_mb,
                "healthy": not any_down,
            }
        else:
            target = await self._fetch_local_target_status()
            self._last_target_status = target
            latency_ms = round(float(target.get("request_latency_seconds", 0.045)) * 1000.0, 1)
            error_pct = round(float(target.get("error_rate_ratio", 0.0)) * 100.0, 1)
            point = {
                "ts": now_label,
                "latency_ms": latency_ms,
                "error_pct": error_pct,
                "disk_mb": round(float(target.get("log_disk_usage_mb", disk_mb)), 1),
                "healthy": bool(target.get("healthy", True)),
            }

        self._series.append(point)

        now = time.monotonic()
        if include_containers and (now - self._last_container_ts >= 8.0 or not self._containers):
            self._last_container_ts = now
            self._host_mem = self._read_host_memory()
            monitored = self.registry.all_monitored_containers()
            if self.settings.aegis_runtime_mode == "docker":
                self._containers = await asyncio.to_thread(self._collect_docker_stats, monitored)
                self._prom_targets_up, self._prom_targets_total = await self._fetch_prom_targets()
            else:
                self._containers = self._collect_local_mock_containers(monitored)
                self._prom_targets_up, self._prom_targets_total = (4, 4)

        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        series = list(self._series)
        if len(series) < 8:
            base = (
                series[-1]
                if series
                else {
                    "ts": "--:--:--",
                    "latency_ms": 25.0,
                    "error_pct": 0.0,
                    "disk_mb": 0.0,
                    "healthy": True,
                }
            )
            series = [dict(base) for _ in range(8 - len(series))] + series

        total_container_mb = round(sum(c.get("mem_used_mb", 0.0) for c in self._containers), 1)
        up_count = sum(1 for c in self._containers if c.get("status") == "running")

        return {
            "runtime_mode": self.settings.aegis_runtime_mode,
            "project": self.registry.project,
            "series": series,
            "target": self._last_target_status,
            "services_health": self._services_health,
            "containers": self._containers,
            "containers_up": up_count,
            "containers_total": len(self._containers),
            "containers_mem_total_mb": total_container_mb,
            "host_memory": self._host_mem,
            "prometheus": {
                "targets_up": self._prom_targets_up,
                "targets_total": self._prom_targets_total,
            },
        }

    def _measure_safe_log_disk_mb(self) -> float:
        p = self.settings.safe_log_path
        if not p.exists():
            return 0.0
        total = sum(f.stat().st_size for f in p.glob("*.log") if f.is_file())
        return round(total / (1024 * 1024), 2)

    async def _probe_all_cmdb_services(self) -> dict[str, dict[str, Any]]:
        async def probe_one(svc: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            name = str(svc["name"])
            probe_type = str(svc.get("probe_type", "http"))
            t0 = time.perf_counter()
            if probe_type == "tcp":
                host = str(svc.get("host") or svc.get("container") or name)
                port = int(svc.get("port") or 3306)
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=2.0)
                    writer.close()
                    await writer.wait_closed()
                    ok = True
                    detail = f"TCP :{port} OPEN"
                except Exception:
                    ok = False
                    detail = f"TCP :{port} DOWN"
                lat = round((time.perf_counter() - t0) * 1000.0, 1)
                return name, {"healthy": ok, "latency_ms": lat, "detail": detail, "role": svc.get("role")}

            url = str(svc.get("health_url") or "")
            kw = str(svc.get("expect_keyword") or "")
            try:
                async with httpx.AsyncClient(timeout=2.5, follow_redirects=True) as client:
                    resp = await client.get(url)
                    ok = resp.status_code == 200 and ((not kw) or (kw in resp.text))
                    detail = f"HTTP {resp.status_code}" + ("" if ok else " ERR")
            except Exception:
                ok = False
                detail = "DOWN"
            lat = round((time.perf_counter() - t0) * 1000.0, 1)
            return name, {"healthy": ok, "latency_ms": lat, "detail": detail, "role": svc.get("role")}

        pairs = await asyncio.gather(*(probe_one(s) for s in self.registry.services))
        return dict(pairs)

    async def _fetch_local_target_status(self) -> dict[str, Any]:
        base = self.settings.target_app_url.rstrip("/")
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                resp = await client.get(f"{base}/internal/status")
                if resp.status_code == 200:
                    return {"reachable": True, **resp.json()}
        except Exception as exc:
            return {"reachable": False, "healthy": False, "error": str(exc)}
        return {"reachable": False, "healthy": False}

    async def _fetch_prom_targets(self) -> tuple[int, int]:
        prom_base = self.settings.prometheus_url.rstrip("/")
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                resp = await client.get(f"{prom_base}/api/v1/targets")
                if resp.status_code == 200:
                    targets = resp.json().get("data", {}).get("activeTargets", [])
                    up = sum(1 for t in targets if t.get("health") == "up")
                    return up, len(targets)
        except Exception:
            pass
        return 0, 0

    @staticmethod
    def _collect_docker_stats(monitored: list[tuple[str, float]]) -> list[dict[str, Any]]:
        try:
            import docker

            client = docker.from_env()

            def _fetch_one(spec: tuple[str, float]) -> dict[str, Any]:
                name, default_limit = spec
                try:
                    c = client.containers.get(name)
                    status = c.status
                    if status != "running":
                        return {
                            "name": name,
                            "status": status,
                            "mem_used_mb": 0.0,
                            "mem_limit_mb": default_limit,
                            "cpu_pct": 0.0,
                        }
                    st = c.stats(stream=False)
                    mem_stats = st.get("memory_stats", {})
                    usage = float(mem_stats.get("usage", 0))
                    cache = float(mem_stats.get("stats", {}).get("inactive_file", 0))
                    used_mb = round(max(usage - cache, 0.0) / (1024 * 1024), 1)
                    limit_raw = float(mem_stats.get("limit", default_limit * 1024 * 1024))
                    limit_mb = round(min(limit_raw / (1024 * 1024), default_limit), 0) or default_limit

                    cpu_delta = float(
                        st.get("cpu_stats", {}).get("cpu_usage", {}).get("total_usage", 0)
                    ) - float(
                        st.get("precpu_stats", {}).get("cpu_usage", {}).get("total_usage", 0)
                    )
                    sys_delta = float(
                        st.get("cpu_stats", {}).get("system_cpu_usage", 0)
                    ) - float(st.get("precpu_stats", {}).get("system_cpu_usage", 0))
                    online_cpus = int(st.get("cpu_stats", {}).get("online_cpus") or 1)
                    cpu_pct = (
                        round((cpu_delta / sys_delta) * online_cpus * 100.0, 2)
                        if sys_delta > 0 and cpu_delta > 0
                        else 0.0
                    )
                    return {
                        "name": name,
                        "status": status,
                        "mem_used_mb": used_mb,
                        "mem_limit_mb": limit_mb,
                        "cpu_pct": cpu_pct,
                    }
                except Exception:
                    return {
                        "name": name,
                        "status": "stopped",
                        "mem_used_mb": 0.0,
                        "mem_limit_mb": default_limit,
                        "cpu_pct": 0.0,
                    }

            with ThreadPoolExecutor(max_workers=max(1, len(monitored))) as pool:
                return list(pool.map(_fetch_one, monitored))
        except Exception:
            return TelemetryCollector._collect_local_mock_containers(monitored)

    @staticmethod
    def _collect_local_mock_containers(monitored: list[tuple[str, float]]) -> list[dict[str, Any]]:
        if not monitored:
            monitored = [
                ("minishop-web", 64.0),
                ("minishop-backend", 420.0),
                ("minishop-mysql", 420.0),
                ("aegis-ops", 384.0),
                ("aegis-prometheus", 256.0),
            ]
        sample_used = {
            "minishop-web": 12.4,
            "minishop-backend": 248.0,
            "minishop-mysql": 215.0,
            "aegis-ops": 62.0,
            "aegis-prometheus": 28.0,
            "aegis-alertmanager": 17.5,
            "aegis-blackbox": 11.2,
        }
        return [
            {
                "name": name,
                "status": "running",
                "mem_used_mb": sample_used.get(name, 32.0),
                "mem_limit_mb": limit,
                "cpu_pct": 0.2,
            }
            for name, limit in monitored
        ]

    @staticmethod
    def _read_host_memory() -> dict[str, Any]:
        if os.path.exists("/proc/meminfo"):
            try:
                vals: dict[str, float] = {}
                with open("/proc/meminfo", encoding="utf-8") as fp:
                    for line in fp:
                        parts = line.split()
                        if len(parts) >= 2:
                            vals[parts[0].rstrip(":")] = float(parts[1]) / 1024.0
                total_mb = round(vals.get("MemTotal", 0.0), 0)
                avail_mb = round(vals.get("MemAvailable", vals.get("MemFree", 0.0)), 0)
                swap_total = vals.get("SwapTotal", 0.0)
                swap_free = vals.get("SwapFree", 0.0)
                swap_pct = (
                    round(((swap_total - swap_free) / swap_total) * 100.0, 1)
                    if swap_total > 0
                    else 0.0
                )
                return {
                    "total_mb": total_mb,
                    "available_mb": avail_mb,
                    "swap_used_pct": swap_pct,
                }
            except Exception:
                pass
        return {"total_mb": 4096.0, "available_mb": 2400.0, "swap_used_pct": 0.0}


_collector: TelemetryCollector | None = None


def get_telemetry() -> TelemetryCollector:
    global _collector
    if _collector is None:
        _collector = TelemetryCollector()
    return _collector
