"""Domain models, enums, and API request/response schemas."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"


class RiskLevel(str, Enum):
    L1 = "L1"  # Read-only observation & alert enrichment
    L2 = "L2"  # Safe idempotent auto-remediation with post-verification
    L3 = "L3"  # High-risk change requiring human approval


class IncidentStatus(str, Enum):
    OPEN = "open"
    DIAGNOSING = "diagnosing"
    AWAITING_APPROVAL = "awaiting_approval"
    REMEDIATING = "remediating"
    VERIFYING = "verifying"
    RESOLVED = "resolved"
    FAILED = "failed"
    REJECTED = "rejected"


class ActionStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    RUNNING = "running"
    VERIFIED = "verified"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"
    BLOCKED = "blocked"


class AlertItem(BaseModel):
    """Single alert payload compatible with Alertmanager webhook v4."""

    status: str = "firing"
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: str | None = None
    endsAt: str | None = None
    generatorURL: str | None = None
    fingerprint: str | None = None


class AlertmanagerWebhookPayload(BaseModel):
    """Standard Prometheus Alertmanager webhook payload."""

    version: str = "4"
    groupKey: str | None = None
    status: str = "firing"
    receiver: str = "aegisops"
    groupLabels: dict[str, str] = Field(default_factory=dict)
    commonLabels: dict[str, str] = Field(default_factory=dict)
    commonAnnotations: dict[str, str] = Field(default_factory=dict)
    alerts: list[AlertItem] = Field(default_factory=list)


class DiagnosticStep(BaseModel):
    """Single read-only tool invocation trace recorded by the RCA agent."""

    step: int
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    summary: str
    duration_ms: int = 0
    raw_preview: str = ""


class RCAResult(BaseModel):
    """Structured root-cause analysis produced by the RCA agent."""

    root_cause: str
    evidence: list[str] = Field(default_factory=list)
    impact: str = ""
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    recommended_action: str = "observe_only"
    action_params: dict[str, Any] = Field(default_factory=dict)
    risk_level: RiskLevel = RiskLevel.L1
    reasoning_summary: str = ""
    engine: str = "local_expert_engine"


class PolicyDecision(BaseModel):
    """Result from the deterministic security guardrail engine."""

    allowed: bool
    effective_risk_level: RiskLevel
    require_approval: bool
    blocked: bool = False
    reason: str
    overridden_from_llm: bool = False


class ApprovalDecisionRequest(BaseModel):
    """Human-in-the-loop approval request for L3 actions."""

    approved: bool
    operator: str = "sre-admin"
    comment: str = ""


class ChaosScenarioRequest(BaseModel):
    """Request to trigger a built-in chaos drill scenario."""

    scenario: str
    trigger_alert: bool = True


class ServiceOnboardRequest(BaseModel):
    """Zero-script Web UI request to onboard/update a production service into CMDB & File-SD."""

    name: str
    target: str
    role: str = "stateless_app"
    container: str = ""
    subtitle: str = ""
    expect_keyword: str = ""
    upstream: str = ""
    project_name: str = ""
    mem_limit_mb: int = 256


class DashboardMetrics(BaseModel):
    """Key SRE metrics displayed on the main console and usable on resumes."""

    total_alerts_received: int = 0
    deduplicated_alerts: int = 0
    noise_reduction_rate: float = 0.0
    total_incidents: int = 0
    active_incidents: int = 0
    resolved_incidents: int = 0
    pending_approvals: int = 0
    avg_mttd_seconds: float = 0.0
    avg_mttr_seconds: float = 0.0
    auto_remediation_attempts: int = 0
    auto_remediation_successes: int = 0
    auto_remediation_rate: float = 0.0
    l3_blocked_count: int = 0
