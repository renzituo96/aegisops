"""Configuration-Driven Lightweight CMDB with Prometheus File-SD Sync & Docker Label Auto-Discovery.

Zero-Script Onboarding Channels:
1. Web Console Service Management API (POST /api/v1/services, DELETE /api/v1/services/{name})
2. Docker Label Auto-Discovery (containers with label `aegis.enable=true`)

Every change atomically updates infra/services.yaml, writes Prometheus file_sd_configs JSON
(auto-reloaded by Prometheus within 5s without restart), and ensures a default Runbook SOP.
"""

from __future__ import annotations

import errno
import json
import os
import re
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from app.config import Settings, get_settings

VALID_ROLES = {"gateway", "stateless_app", "stateful_db"}
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    try:
        os.replace(tmp, path)
    except OSError as exc:
        # Docker single-file bind mounts (e.g. services.yaml) raise EBUSY on rename(2).
        if exc.errno in (errno.EBUSY, errno.EXDEV, errno.EPERM):
            path.write_text(content, encoding="utf-8")
            try:
                tmp.unlink()
            except OSError:
                pass
        else:
            raise


class ServiceRegistry:
    """Thread-safe declarative CMDB managing onboarded services, File-SD targets, and Runbooks."""

    def __init__(
        self,
        config_path: Path | None = None,
        sd_dir: Path | None = None,
        knowledge_dir: Path | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.config_path = config_path or self.settings.services_config_path
        self.sd_dir = sd_dir or self.settings.prom_sd_path
        self.knowledge_dir = knowledge_dir or self.settings.knowledge_dir
        self._lock = threading.RLock()
        self._data: dict[str, Any] = {}
        self.reload()

    def reload(self) -> dict[str, Any]:
        with self._lock:
            if self.config_path.exists():
                raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}
                if isinstance(raw, dict):
                    self._data = raw
                    return self._data
            self._data = {
                "project": {
                    "name": "AegisOps",
                    "display_name": "生产运维纳管平台",
                    "entry_port": 80,
                    "entry_label": "打开业务前台",
                },
                "services": [],
                "platform_containers": [
                    {"name": "aegis-ops", "mem_limit_mb": 384},
                    {"name": "aegis-prometheus", "mem_limit_mb": 256},
                    {"name": "aegis-alertmanager", "mem_limit_mb": 64},
                    {"name": "aegis-blackbox", "mem_limit_mb": 48},
                ],
            }
            return self._data

    def _persist(self) -> None:
        header = (
            "# ==============================================================================\n"
            "# AegisOps 轻量级 CMDB 业务接入清单（由 Web 控制台与 Docker Label 自动维护）\n"
            "# ==============================================================================\n\n"
        )
        dumped = yaml.safe_dump(self._data, allow_unicode=True, sort_keys=False)
        _atomic_write_text(self.config_path, header + dumped)

    @property
    def project(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data.get("project", {}))

    @property
    def services(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(s) for s in self._data.get("services", [])]

    @property
    def platform_containers(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(c) for c in self._data.get("platform_containers", [])]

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

    def upsert_service(
        self,
        *,
        name: str,
        target: str,
        role: str = "stateless_app",
        container: str = "",
        subtitle: str = "",
        expect_keyword: str = "",
        upstream: str = "",
        project_name: str = "",
        mem_limit_mb: int = 256,
        source: str = "web_ui",
        auto_runbook: bool = True,
    ) -> dict[str, Any]:
        """Register or update a business service in CMDB, sync Prometheus File-SD, and create Runbook."""
        clean_name = name.strip()
        if not SAFE_NAME_RE.match(clean_name):
            raise ValueError("服务名仅支持字母、数字及 ._- 字符（1~63位）")

        clean_role = role.strip().lower()
        if clean_role not in VALID_ROLES:
            raise ValueError(f"不支持的服务角色 '{role}'，可选值: gateway | stateless_app | stateful_db")

        clean_target = target.strip()
        if not clean_target:
            raise ValueError("探测地址不能为空（例如 http://pay-service:8090/health 或 pay-redis:6379）")

        if clean_target.startswith(("http://", "https://")):
            parsed = urlparse(clean_target)
            if not parsed.hostname:
                raise ValueError(f"无效的 HTTP 探测地址: {clean_target}")
            probe_type = "http"
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            health_url = clean_target
        else:
            if ":" not in clean_target:
                raise ValueError(f"TCP 探测地址需包含端口，例如 host:port，当前: {clean_target}")
            host_part, port_str = clean_target.rsplit(":", 1)
            try:
                port = int(port_str)
            except ValueError as exc:
                raise ValueError(f"无效端口号: {port_str}") from exc
            probe_type = "tcp"
            host = host_part.strip()
            health_url = ""

        clean_container = (container or clean_name).strip()
        allowed_actions = (
            ["restart_database", "observe_only"]
            if clean_role == "stateful_db"
            else ["restart_service", "observe_only"]
        )
        default_subtitle = {
            "gateway": "前端 / 网关代理",
            "stateless_app": "无状态业务服务",
            "stateful_db": "有状态数据库/缓存 (L3)",
        }[clean_role]

        record: dict[str, Any] = {
            "name": clean_name,
            "display_name": clean_name,
            "subtitle": subtitle.strip() or default_subtitle,
            "container": clean_container,
            "role": clean_role,
            "port": port,
            "probe_type": probe_type,
            "mem_limit_mb": max(32, int(mem_limit_mb)),
            "upstream": upstream.strip(),
            "project": project_name.strip() or self.project.get("name", "Production"),
            "source": source,
            "allowed_actions": allowed_actions,
        }
        if probe_type == "http":
            record["health_url"] = health_url
            if expect_keyword.strip():
                record["expect_keyword"] = expect_keyword.strip()
        else:
            record["host"] = host

        with self._lock:
            services = list(self._data.get("services", []))
            replaced = False
            for idx, existing in enumerate(services):
                if str(existing.get("name", "")).lower() == clean_name.lower():
                    services[idx] = record
                    replaced = True
                    break
            if not replaced:
                services.append(record)
            self._data["services"] = services
            self._persist()
            sd_summary = self.sync_prometheus_sd()

        if auto_runbook:
            self.ensure_default_runbook(record)

        return {"service": record, "updated": replaced, "sd_sync": sd_summary}

    def remove_service(self, name: str) -> dict[str, Any]:
        """Remove an onboarded service from CMDB and Prometheus File-SD."""
        target = name.strip().lower()
        with self._lock:
            services = list(self._data.get("services", []))
            kept = [s for s in services if str(s.get("name", "")).lower() != target]
            if len(kept) == len(services):
                raise KeyError(f"未在 CMDB 中找到服务 '{name}'")
            self._data["services"] = kept
            self._persist()
            sd_summary = self.sync_prometheus_sd()

        safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", name).lower()
        auto_rb = self.knowledge_dir / f"rb_auto_{safe_slug}.yaml"
        if auto_rb.exists():
            try:
                auto_rb.unlink()
            except OSError:
                pass
        return {"removed": name, "sd_sync": sd_summary}

    def sync_prometheus_sd(self) -> dict[str, int]:
        """Atomically render Prometheus file_sd_configs JSON files (auto-picked up every 5s)."""
        with self._lock:
            http_2xx: list[dict[str, Any]] = []
            http_api: list[dict[str, Any]] = []
            tcp_list: list[dict[str, Any]] = []
            default_proj = str(self._data.get("project", {}).get("name", "Production"))

            for svc in self._data.get("services", []):
                name = str(svc.get("name", ""))
                role = str(svc.get("role", "stateless_app"))
                proj = str(svc.get("project") or default_proj)
                labels = {"service": name, "project": proj, "role": role}
                probe_type = str(svc.get("probe_type", "http"))

                if probe_type == "tcp":
                    host = str(svc.get("host") or svc.get("container") or name)
                    port = int(svc.get("port") or 3306)
                    tcp_list.append({"targets": [f"{host}:{port}"], "labels": labels})
                else:
                    url = str(svc.get("health_url") or f"http://{name}:{svc.get('port', 80)}/")
                    kw = str(svc.get("expect_keyword") or "")
                    if '"code":200' in kw or "'code':200" in kw or "code:200" in kw:
                        http_api.append({"targets": [url], "labels": labels})
                    else:
                        http_2xx.append({"targets": [url], "labels": labels})

            self.sd_dir.mkdir(parents=True, exist_ok=True)
            _atomic_write_text(
                self.sd_dir / "sd_http_2xx.json",
                json.dumps(http_2xx, ensure_ascii=False, indent=2) + "\n",
            )
            _atomic_write_text(
                self.sd_dir / "sd_http_api.json",
                json.dumps(http_api, ensure_ascii=False, indent=2) + "\n",
            )
            _atomic_write_text(
                self.sd_dir / "sd_tcp.json",
                json.dumps(tcp_list, ensure_ascii=False, indent=2) + "\n",
            )
            return {
                "http_2xx": len(http_2xx),
                "http_api": len(http_api),
                "tcp": len(tcp_list),
            }

    def ensure_default_runbook(self, svc: dict[str, Any]) -> Path | None:
        """Create a baseline Runbook SOP in knowledge/ if no static SOP already covers this service."""
        svc_name = str(svc["name"])
        if self.knowledge_dir.exists():
            for path in self.knowledge_dir.glob("*.yaml"):
                try:
                    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                    if str(data.get("service", "")).lower() == svc_name.lower():
                        return None  # Handcrafted or existing SOP already present
                except Exception:
                    continue

        safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", svc_name).lower()
        rb_path = self.knowledge_dir / f"rb_auto_{safe_slug}.yaml"
        is_db = str(svc.get("role")) == "stateful_db"
        risk = "L3" if is_db else "L2"
        action = "restart_database" if is_db else "restart_service"
        alerts = ["DatabaseDown"] if is_db else ["ServiceDown", "ServiceLatencyHigh"]

        rb_doc = {
            "id": f"rb-auto-{safe_slug}",
            "title": f"{svc_name} {'有状态数据库 L3 人工审批' if is_db else '自动恢复'} SOP",
            "alert_names": alerts,
            "service": svc_name,
            "risk_level": risk,
            "remediation_action_id": action,
            "keywords": [svc_name, str(svc.get("subtitle", "")), str(svc.get("role", ""))],
            "symptoms": [f"probe_success{{service='{svc_name}'}} == 0"],
            "diagnostic_steps": [
                f"调用 check_service_health 核查 {svc_name} 容器与探针状态",
                f"调用 fetch_service_logs 读取 {svc_name} 最近运行与错误日志",
            ],
            "verification_check": (
                f"审批后拉起 {svc_name} 并验证 TCP 端口及下游业务读写正常。"
                if is_db
                else f"重启/拉起 {svc_name} 后验证探测接口恢复 200。"
            ),
            "sop_markdown": (
                f"### 自动生成标准处置 SOP ({risk})\n"
                f"1. 核查 `{svc_name}` 容器状态、错误日志及上下游依赖健康度。\n"
                f"2. {'有状态数据层组件强制走 L3 人工审批后再执行 `restart_database`。' if is_db else '确认无状态业务故障后执行 `restart_service` 并自动验活。'}\n"
            ),
        }
        _atomic_write_text(rb_path, yaml.safe_dump(rb_doc, allow_unicode=True, sort_keys=False))
        return rb_path

    def discover_docker_labeled_services(self) -> list[str]:
        """Auto-discover running Docker containers carrying label `aegis.enable=true`."""
        if self.settings.aegis_runtime_mode != "docker":
            return []
        discovered: list[str] = []
        try:
            import docker

            client = docker.from_env()
            containers = client.containers.list(filters={"label": "aegis.enable=true"})
            for c in containers:
                labels = c.labels or {}
                svc_name = str(labels.get("aegis.name") or c.name).strip()
                if self.get_service(svc_name) is not None:
                    continue
                target = str(labels.get("aegis.health") or "").strip()
                if not target:
                    continue
                role = str(labels.get("aegis.role") or "").strip().lower()
                if role not in VALID_ROLES:
                    role = "stateful_db" if self.is_stateful_db(svc_name) else "stateless_app"
                self.upsert_service(
                    name=svc_name,
                    target=target,
                    role=role,
                    container=c.name,
                    subtitle=str(labels.get("aegis.subtitle") or ""),
                    expect_keyword=str(labels.get("aegis.keyword") or ""),
                    upstream=str(labels.get("aegis.upstream") or ""),
                    project_name=str(labels.get("aegis.project") or "AutoDiscovered"),
                    mem_limit_mb=int(labels.get("aegis.mem_limit_mb") or 256),
                    source="docker_label",
                    auto_runbook=True,
                )
                discovered.append(svc_name)
        except Exception:
            return []
        return discovered

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "project": dict(self._data.get("project", {})),
                "services": [dict(s) for s in self._data.get("services", [])],
                "platform_containers": [dict(c) for c in self._data.get("platform_containers", [])],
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
