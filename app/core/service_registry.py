"""Configuration-Driven Lightweight CMDB (Service Registry) loader.

Reads infra/services.yaml so any company project (e.g. MiniShop) can be onboarded
into AegisOps declaratively without modifying platform code.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from app.config import Settings, get_settings


class ServiceRegistry:
    """Declarative CMDB storing onboarded business services, roles, probes, and guardrails."""

    def __init__(self, config_path: Path | None = None, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.config_path = config_path or self.settings.services_config_path
        self._data: dict[str, Any] = {}
        self.reload()

    def reload(self) -> dict[str, Any]:
        if self.config_path.exists():
            raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}
            if isinstance(raw, dict):
                self._data = raw
                return self._data
        self._data = {
            "project": {"name": "AegisOps", "display_name": "AegisOps 演示环境", "entry_port": 8080},
            "services": [],
            "platform_containers": [],
        }
        return self._data

    @property
    def project(self) -> dict[str, Any]:
        return self._data.get("project", {})

    @property
    def services(self) -> list[dict[str, Any]]:
        return list(self._data.get("services", []))

    @property
    def platform_containers(self) -> list[dict[str, Any]]:
        return list(self._data.get("platform_containers", []))

    def get_service(self, name_or_container: str) -> dict[str, Any] | None:
        target = (name_or_container or "").strip().lower()
        for svc in self.services:
            if (
                str(svc.get("name", "")).lower() == target
                or str(svc.get("container", "")).lower() == target
            ):
                return svc
        return None

    def is_stateful_db(self, name_or_container: str) -> bool:
        svc = self.get_service(name_or_container)
        if svc and str(svc.get("role", "")).lower() == "stateful_db":
            return True
        lower = (name_or_container or "").lower()
        return any(tag in lower for tag in ("mysql", "postgres", "redis", "mongo", "mariadb"))

    def primary_api_service(self) -> dict[str, Any] | None:
        for svc in self.services:
            if svc.get("role") == "stateless_app":
                return svc
        return self.services[0] if self.services else None

    def all_allowed_targets(self) -> list[str]:
        targets = set(self.settings.allowed_targets_list)
        for svc in self.services:
            if svc.get("name"):
                targets.add(str(svc["name"]))
            if svc.get("container"):
                targets.add(str(svc["container"]))
        return sorted(targets)

    def all_monitored_containers(self) -> list[tuple[str, float]]:
        out: list[tuple[str, float]] = []
        seen: set[str] = set()
        for svc in self.services:
            cname = str(svc.get("container") or svc.get("name") or "")
            if cname and cname not in seen:
                seen.add(cname)
                out.append((cname, float(svc.get("mem_limit_mb", 256.0))))
        for pc in self.platform_containers:
            cname = str(pc.get("name") or "")
            if cname and cname not in seen:
                seen.add(cname)
                out.append((cname, float(pc.get("mem_limit_mb", 128.0))))
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "services": self.services,
            "platform_containers": self.platform_containers,
        }


_registry: ServiceRegistry | None = None


def get_service_registry() -> ServiceRegistry:
    global _registry
    if _registry is None:
        _registry = ServiceRegistry()
    return _registry


def set_service_registry(reg: ServiceRegistry | None) -> None:
    global _registry
    _registry = reg
