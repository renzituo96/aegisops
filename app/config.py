"""Application configuration loaded from environment variables and .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Centralized configuration for AegisOps."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Runtime
    aegis_runtime_mode: Literal["local", "docker"] = "local"
    aegis_host: str = "0.0.0.0"
    aegis_port: int = 8000
    aegis_db_path: str = "./data/aegisops.db"

    # LLM settings
    aegis_llm_mode: Literal["auto", "openai", "mock"] = "auto"
    llm_base_url: str = "https://api.deepseek.com/v1"
    llm_api_key: str = ""
    llm_model: str = "deepseek-chat"
    llm_timeout_seconds: int = 90

    # Observability & target endpoints
    prometheus_url: str = "http://127.0.0.1:9090"
    target_app_url: str = "http://127.0.0.1:8001"
    target_nginx_url: str = "http://127.0.0.1:8080"
    services_config: str = "./infra/services.yaml"
    prom_sd_dir: str = "./infra/prometheus/sd"

    # Security guardrails
    allowed_targets: str = (
        "minishop-web,minishop-backend,minishop-mysql,"
        "demo-app,aegis-demo-app,demo-nginx,aegis-demo-nginx"
    )
    safe_log_dir: str = "./data/sim_logs"
    auto_remediate_l2: bool = True
    remediation_cooldown_seconds: int = 30
    circuit_breaker_max_failures: int = 3
    alert_dedup_window_seconds: int = 300

    # Notification webhook
    notify_webhook_type: Literal["none", "feishu", "dingtalk", "wecom", "generic"] = "none"
    notify_webhook_url: str = ""

    @property
    def effective_llm_mode(self) -> Literal["openai", "mock"]:
        """Determine whether to call an external LLM or use the local expert engine."""
        if self.aegis_llm_mode == "mock":
            return "mock"
        if self.aegis_llm_mode == "openai":
            return "openai"
        return "openai" if bool(self.llm_api_key.strip()) else "mock"

    @property
    def allowed_targets_list(self) -> list[str]:
        return [t.strip() for t in self.allowed_targets.split(",") if t.strip()]

    @property
    def db_path(self) -> Path:
        p = Path(self.aegis_db_path)
        if not p.is_absolute():
            p = (PROJECT_ROOT / p).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def safe_log_path(self) -> Path:
        p = Path(self.safe_log_dir)
        if not p.is_absolute():
            p = (PROJECT_ROOT / p).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def knowledge_dir(self) -> Path:
        return (PROJECT_ROOT / "knowledge").resolve()

    @property
    def services_config_path(self) -> Path:
        p = Path(self.services_config)
        if not p.is_absolute():
            p = (PROJECT_ROOT / p).resolve()
        return p

    @property
    def prom_sd_path(self) -> Path:
        p = Path(self.prom_sd_dir)
        if not p.is_absolute():
            p = (PROJECT_ROOT / p).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
