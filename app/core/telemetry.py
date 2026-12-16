"""Live telemetry ring-buffer and container/host resource collector for the NOC Big Screen."""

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

MONITORED_CONTAINERS = (
    ("aegis-ops", 384.0),
    ("aegis-demo-app", 192.0),
    ("aegis-prometheus", 256.0),
    ("aegis-alertmanager", 64.0),
    ("aegis-demo-nginx", 64.0),
)


class TelemetryCollector:
    """Samples target_app metrics and container/host telemetry into a fast in-memory ring buffer."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._series: deque[dict[str, Any]] = deque(maxlen=24)
        self._containers: list[dict[str, Any]] = []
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

    async def sample_once(self, *, include_containers: bool = True) -> dict[str, Any]:
        """Collect one live telemetry point from target_app + Prometheus + Docker/host."""
        now_label = datetime.now(timezone.utc).strftime("%H:%M:%S")
        target = await self._fetch_target_status()
        self._last_target_status = target

        latency_ms = round(float(target.get("request_latency_seconds", 0.045)) * 1000.0, 1)
        error_pct = round(float(target.get("error_rate_ratio", 0.0)) * 100.0, 1)
        mem_mb = round(float(target.get("memory_usage_mb", 68.4)), 1)
        disk_mb = round(float(target.get("log_disk_usage_mb", 0.0)), 1)

        point = {
            "ts": now_label,
            "latency_ms": latency_ms,
            "error_pct": error_pct,
            "memory_mb": mem_mb,
            "disk_mb": disk_mb,
            "healthy": bool(target.get("healthy", True)),
        }
        self._series.append(point)

        # Refresh slower container/host/Prometheus stats at most every 8s
        now = time.monotonic()
        if include_containers and (now - self._last_container_ts >= 8.0 or not self._containers):
            self._last_container_ts = now
            self._host_mem = self._read_host_memory()
            if self.settings.aegis_runtime_mode == "docker":
                self._containers = await asyncio.to_thread(self._collect_docker_stats)
                self._prom_targets_up, self._prom_targets_total = await self._fetch_prom_targets()
            else:
                self._containers = self._collect_local_mock_containers(mem_mb)
                self._prom_targets_up, self._prom_targets_total = (2, 2)

        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        """Return latest ring buffer and container stats for the UI."""
        series = list(self._series)
        # Seed initial points if freshly booted so the curve looks clean immediately
        if len(series) < 8:
            base = series[-1] if series else {
                "ts": "--:--:--",
                "latency_ms": 45.0,
                "error_pct": 0.0,
                "memory_mb": 68.4,
                "disk_mb": 0.0,
                "healthy": True,
            }
            padded = [dict(base) for _ in range(8 - len(series))] + series
            series = padded

        total_container_mb = round(sum(c.get("mem_used_mb", 0.0) for c in self._containers), 1)
        up_count = sum(1 for c in self._containers if c.get("status") == "running")

        return {
            "runtime_mode": self.settings.aegis_runtime_mode,
            "series": series,
            "target": self._last_target_status,
            "containers": self._containers,
            "containers_up": up_count,
            "containers_total": len(self._containers) or len(MONITORED_CONTAINERS),
            "containers_mem_total_mb": total_container_mb,
            "host_memory": self._host_mem,
            "prometheus": {
                "targets_up": self._prom_targets_up,
                "targets_total": self._prom_targets_total,
            },
        }

    async def _fetch_target_status(self) -> dict[str, Any]:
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
    def _collect_docker_stats() -> list[dict[str, Any]]:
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
                        "status": "unknown",
                        "mem_used_mb": 0.0,
                        "mem_limit_mb": default_limit,
                        "cpu_pct": 0.0,
                    }

            with ThreadPoolExecutor(max_workers=len(MONITORED_CONTAINERS)) as pool:
                return list(pool.map(_fetch_one, MONITORED_CONTAINERS))
        except Exception:
            return TelemetryCollector._collect_local_mock_containers(68.4)

    @staticmethod
    def _collect_local_mock_containers(app_mem_mb: float) -> list[dict[str, Any]]:
        return [
            {"name": "aegis-ops", "status": "running", "mem_used_mb": 78.5, "mem_limit_mb": 384.0, "cpu_pct": 0.6},
            {"name": "aegis-demo-app", "status": "running", "mem_used_mb": min(app_mem_mb, 190.0), "mem_limit_mb": 192.0, "cpu_pct": 0.3},
            {"name": "aegis-prometheus", "status": "running", "mem_used_mb": 25.0, "mem_limit_mb": 256.0, "cpu_pct": 0.2},
            {"name": "aegis-alertmanager", "status": "running", "mem_used_mb": 17.2, "mem_limit_mb": 64.0, "cpu_pct": 0.1},
            {"name": "aegis-demo-nginx", "status": "running", "mem_used_mb": 8.9, "mem_limit_mb": 64.0, "cpu_pct": 0.0},
        ]

    @staticmethod
    def _read_host_memory() -> dict[str, Any]:
        # Linux /proc/meminfo works directly inside Docker containers too!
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
