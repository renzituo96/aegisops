"""轻量级服务注册中心：负责维护 infra/services.yaml、同步 Prometheus File-SD 与自动生成基线 SOP。

仅保留两种清晰的审批角色：
  - auto   : AI 自动审批（普通前端/后端服务，AI 诊断后自动修复并验证）
  - manual : 人工审批（数据库/缓存等核心组件，AI 诊断后挂起等待人工点击批准）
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

VALID_ROLES = {"auto", "manual"}
LEGACY_ROLE_MAP = {
    "auto": "auto",
    "gateway": "auto",
    "stateless_app": "auto",
    "manual": "manual",
    "stateful_db": "manual",
}
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")


def normalize_role(role: str | None) -> str:
    """Normalize role string into binary 'auto' (AI 自动审批) or 'manual' (人工审批)."""
    key = (role or "auto").strip().lower()
    if key not in LEGACY_ROLE_MAP:
        raise ValueError(f"不支持的审批角色 '{role}'，仅支持: auto（AI 自动审批）或 manual（人工审批）")
    return LEGACY_ROLE_MAP[key]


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
    """Thread-safe declarative service registry syncing Prometheus File-SD and baseline SOPs."""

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
                    for svc in raw.get("services", []) or []:
                        if isinstance(svc, dict):
                            svc["role"] = LEGACY_ROLE_MAP.get(
                                str(svc.get("role", "auto")).strip().lower(), "auto"
                            )
                    self._data = raw
                    return self._data
            self._data = {
                "project": {
                    "name": "AegisOps",
                    "display_name": "智能运维平台",
                    "entry_port": 80,
                    "entry_label": "打开商城",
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
            "# AegisOps 业务服务清单（由 Web 控制台「+ 接入服务」自动维护）\n"
            "# 角色说明：auto = AI 自动审批 | manual = 人工审批\n"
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

    def requires_manual_approval(self, name_or_container: str) -> bool:
        """Return True if the target service is configured as 'manual' (人工审批)."""
        svc = self.get_service(name_or_container)
        if svc:
            return str(svc.get("role", "auto")).lower() in ("manual", "stateful_db")
        lower = (name_or_container or "").lower()
        return any(tag in lower for tag in ("mysql", "postgres", "redis", "mongo", "mariadb"))

    def is_stateful_db(self, name_or_container: str) -> bool:
        """Backward-compatible alias for requires_manual_approval."""
        return self.requires_manual_approval(name_or_container)

    def primary_api_service(self) -> dict[str, Any] | None:
        svcs = self.services
        # Prefer auto-mode backend/API HTTP service (non-port-80 or keyword-checked)
        for svc in svcs:
            if (
                svc.get("role") == "auto"
                and svc.get("probe_type") == "http"
                and (svc.get("port") != 80 or '"code":200' in str(svc.get("expect_keyword", "")))
            ):
                return svc
        for svc in svcs:
            if svc.get("role") == "auto" and svc.get("probe_type") == "http":
                return svc
        return svcs[0] if svcs else None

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
        role: str = "auto",
        container: str = "",
        subtitle: str = "",
        expect_keyword: str = "",
        upstream: str = "",
        project_name: str = "",
        mem_limit_mb: int = 256,
        auto_runbook: bool = True,
    ) -> dict[str, Any]:
        """Register or update a business service, sync Prometheus File-SD, and create baseline SOP."""
        clean_name = name.strip()
        if not SAFE_NAME_RE.match(clean_name):
            raise ValueError("服务名仅支持字母、数字及 ._- 字符（1~63位）")

        clean_role = normalize_role(role)
        clean_target = target.strip()
        if not clean_target:
            raise ValueError("探测地址不能为空（例如 http://order-api:8080/health 或 order-mysql:3306）")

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
                raise ValueError(f"TCP 地址需包含端口，例如 host:port，当前: {clean_target}")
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
            if clean_role == "manual"
            else ["restart_service", "observe_only"]
        )
        default_subtitle = "核心服务（人工审批）" if clean_role == "manual" else "业务服务（AI 自动）"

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
        """Remove an onboarded service and sync Prometheus File-SD."""
        target = name.strip().lower()
        with self._lock:
            services = list(self._data.get("services", []))
            kept = [s for s in services if str(s.get("name", "")).lower() != target]
            if len(kept) == len(services):
                raise KeyError(f"未找到服务 '{name}'")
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
        """Atomically render Prometheus file_sd_configs JSON files (auto-reloaded every 5s)."""
        with self._lock:
            http_2xx: list[dict[str, Any]] = []
            http_api: list[dict[str, Any]] = []
            tcp_list: list[dict[str, Any]] = []
            default_proj = str(self._data.get("project", {}).get("name", "Production"))

            for svc in self._data.get("services", []):
                name = str(svc.get("name", ""))
                role = LEGACY_ROLE_MAP.get(str(svc.get("role", "auto")).lower(), "auto")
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
                        return None
                except Exception:
                    continue

        safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", svc_name).lower()
        rb_path = self.knowledge_dir / f"rb_auto_{safe_slug}.yaml"
        is_manual = str(svc.get("role")) == "manual"
        risk = "L3" if is_manual else "L2"
        action = "restart_database" if is_manual else "restart_service"
        alerts = ["DatabaseDown"] if is_manual else ["ServiceDown", "ServiceLatencyHigh"]

        rb_doc = {
            "id": f"rb-auto-{safe_slug}",
            "title": f"{svc_name} {'人工审批恢复' if is_manual else 'AI 自动恢复'}方案",
            "alert_names": alerts,
            "service": svc_name,
            "risk_level": risk,
            "remediation_action_id": action,
            "keywords": [svc_name, str(svc.get("subtitle", "")), "人工审批" if is_manual else "AI自动"],
            "symptoms": [f"probe_success{{service='{svc_name}'}} == 0"],
            "diagnostic_steps": [
                f"检查 {svc_name} 容器运行状态与端口/接口连通性",
                f"查看 {svc_name} 最近错误日志定位异常原因",
            ],
            "verification_check": (
                f"人工批准后拉起 {svc_name}，并验证端口及依赖业务恢复正常。"
                if is_manual
                else f"重启/拉起 {svc_name} 后验证访问恢复正常。"
            ),
            "sop_markdown": (
                f"### 标准处置方案（{'人工审批' if is_manual else 'AI 自动审批'}）\n"
                f"1. 核查 `{svc_name}` 容器状态、最近日志及上下游依赖。\n"
                f"2. {'该服务已配置为「人工审批」，必须等管理员批准后再执行恢复操作。' if is_manual else '确认故障后由 AI 自动执行重启并验证接口恢复正常。'}\n"
            ),
        }
        _atomic_write_text(rb_path, yaml.safe_dump(rb_doc, allow_unicode=True, sort_keys=False))
        return rb_path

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
