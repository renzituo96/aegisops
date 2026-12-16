"""End-to-End AIOps Incident Orchestrator.

Connects:
  AlertIngestor -> RCAAgent -> PolicyGuard -> Remediator (or L3 Approval Gate) -> Postmortem
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.config import Settings, get_settings
from app.core.alert_ingestor import AlertIngestor
from app.core.diagnostic_tools import DiagnosticToolkit
from app.core.knowledge_base import RunbookKnowledgeBase
from app.core.notifier import Notifier
from app.core.policy_guard import PolicyGuard
from app.core.postmortem import finalize_postmortem_and_learn
from app.core.rca_agent import RCAAgent
from app.core.remediator import Remediator
from app.core.service_registry import ServiceRegistry, get_service_registry
from app.database import Database, get_db, parse_iso, utc_now_iso
from app.models import AlertmanagerWebhookPayload, RiskLevel


def _elapsed_seconds(start_iso: str | None) -> float:
    dt = parse_iso(start_iso)
    if not dt:
        return 0.0
    return round(max((datetime.now(timezone.utc) - dt).total_seconds(), 0.05), 2)


class IncidentOrchestrator:
    """Coordinates the full autonomous diagnosis and guarded remediation lifecycle."""

    def __init__(
        self,
        db: Database | None = None,
        settings: Settings | None = None,
        registry: ServiceRegistry | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db = db or get_db()
        self.registry = registry or get_service_registry()
        self.ingestor = AlertIngestor(db=self.db, settings=self.settings)
        self.kb = RunbookKnowledgeBase(db=self.db, settings=self.settings)
        self.toolkit = DiagnosticToolkit(settings=self.settings, registry=self.registry)
        self.rca_agent = RCAAgent(
            toolkit=self.toolkit, kb=self.kb, settings=self.settings, registry=self.registry
        )
        self.policy_guard = PolicyGuard(
            db=self.db, settings=self.settings, registry=self.registry
        )
        self.remediator = Remediator(
            db=self.db, toolkit=self.toolkit, settings=self.settings, registry=self.registry
        )
        self.notifier = Notifier(db=self.db, settings=self.settings)

    async def handle_webhook(
        self, payload: AlertmanagerWebhookPayload, *, sync: bool = False
    ) -> dict[str, Any]:
        """Ingest alerts and either run pipelines immediately (sync) or return IDs for background execution."""
        result = self.ingestor.ingest_webhook(payload)
        if sync:
            for inc_id in result["new_incident_ids"]:
                await self.process_incident(inc_id)
        return result

    async def process_incident(self, incident_id: int) -> dict[str, Any]:
        """Execute RCA -> PolicyGuard -> (L1 Observe | L2 Auto-Heal | L3 Approval Wait)."""
        incident = self.db.get_incident(incident_id)
        if not incident:
            return {"error": f"Incident {incident_id} not found"}

        # Phase 1: AI Root Cause Analysis
        self.db.update_incident(incident_id, status="diagnosing")
        rca, trace, matched_runbooks = await self.rca_agent.diagnose(incident)

        diagnosed_at = utc_now_iso()
        mttd = _elapsed_seconds(incident["created_at"])

        target = str(rca.action_params.get("target") or incident.get("service") or "demo-app")
        # Normalize gateway alert target when action operates on upstream app
        if rca.recommended_action in ("clear_upstream_fault", "restart_service", "rollback_release"):
            if target == "demo-nginx":
                target = "demo-app"

        # Phase 2: Deterministic Security Guardrail Evaluation
        decision = self.policy_guard.evaluate(
            action_id=rca.recommended_action,
            target=target,
            llm_risk_level=rca.risk_level,
        )

        self.db.update_incident(
            incident_id,
            diagnosed_at=diagnosed_at,
            mttd_seconds=mttd,
            rca_json=rca.model_dump(mode="json"),
            diagnostic_trace_json=[s.model_dump(mode="json") for s in trace],
            matched_runbooks_json=matched_runbooks,
            recommended_action=rca.recommended_action,
            risk_level=decision.effective_risk_level.value,
        )
        self.db.log_audit(
            actor="policy-guard",
            event_type="policy_evaluated",
            incident_id=incident_id,
            risk_level=decision.effective_risk_level.value,
            detail={
                "recommended_action": rca.recommended_action,
                "target": target,
                "allowed": decision.allowed,
                "blocked": decision.blocked,
                "require_approval": decision.require_approval,
                "overridden_from_llm": decision.overridden_from_llm,
                "reason": decision.reason,
            },
        )

        # Branch A: Blocked by Security Guardrails (whitelist violation or circuit breaker)
        if decision.blocked or not decision.allowed:
            self.db.create_remediation_action(
                incident_id=incident_id,
                action_id=rca.recommended_action,
                target=target,
                params=rca.action_params,
                risk_level=decision.effective_risk_level.value,
                status="blocked",
                policy_reason=decision.reason,
            )
            self.db.update_incident(incident_id, status="failed")
            await self.notifier.notify(
                incident_id=incident_id,
                title=f"[安全阻断] Incident #{incident_id} {incident['title']}",
                body=f"根因：{rca.root_cause}\n护栏拦截原因：{decision.reason}",
                risk_level=decision.effective_risk_level.value,
            )
            finalize_postmortem_and_learn(incident_id, db=self.db)
            return self.db.get_incident(incident_id) or {}

        # Branch B: L1 Read-Only Observe -> Resolve immediately with report
        if decision.effective_risk_level == RiskLevel.L1 or rca.recommended_action == "observe_only":
            mttr = _elapsed_seconds(incident["created_at"])
            self.db.update_incident(
                incident_id,
                status="resolved",
                resolved_at=utc_now_iso(),
                mttr_seconds=mttr,
            )
            await self.notifier.notify(
                incident_id=incident_id,
                title=f"[L1 观察闭环] Incident #{incident_id} {incident['title']}",
                body=f"根因：{rca.root_cause}\n策略：{decision.reason}",
                risk_level="L1",
            )
            finalize_postmortem_and_learn(incident_id, db=self.db)
            return self.db.get_incident(incident_id) or {}

        # Branch C: L3 High-Risk or Cooldown Escalation -> Pause for Human Approval
        if decision.require_approval:
            action_rec = self.db.create_remediation_action(
                incident_id=incident_id,
                action_id=rca.recommended_action,
                target=target,
                params=rca.action_params,
                risk_level=decision.effective_risk_level.value,
                status="pending_approval",
                policy_reason=decision.reason,
            )
            self.db.update_incident(incident_id, status="awaiting_approval")
            await self.notifier.notify(
                incident_id=incident_id,
                title=f"[{decision.effective_risk_level.value} 待人工审批] Incident #{incident_id} {incident['title']}",
                body=(
                    f"根因：{rca.root_cause}\n"
                    f"建议动作：{rca.recommended_action} -> {target}\n"
                    f"安全护栏：{decision.reason}\n"
                    f"请前往 AegisOps 控制台审批 Action #{action_rec['id']}。"
                ),
                risk_level=decision.effective_risk_level.value,
            )
            return self.db.get_incident(incident_id) or {}

        # Branch D: L2 Safe Auto-Remediation -> Execute + Verify + Postmortem
        action_rec = self.db.create_remediation_action(
            incident_id=incident_id,
            action_id=rca.recommended_action,
            target=target,
            params=rca.action_params,
            risk_level=decision.effective_risk_level.value,
            status="approved",
            policy_reason=decision.reason,
            requested_by="aegisops-auto-l2",
        )
        exec_res = await self.remediator.execute_action(action_rec)

        if exec_res.get("success"):
            mttr = _elapsed_seconds(incident["created_at"])
            self.db.update_incident(
                incident_id,
                status="resolved",
                resolved_at=utc_now_iso(),
                mttr_seconds=mttr,
            )
            await self.notifier.notify(
                incident_id=incident_id,
                title=f"[L2 自动自愈成功] Incident #{incident_id} {incident['title']}",
                body=(
                    f"根因：{rca.root_cause}\n"
                    f"执行动作：{rca.recommended_action} ({exec_res.get('execution_output')})\n"
                    f"恢复验证：{exec_res.get('verification_output')}\n"
                    f"MTTR：{mttr}s"
                ),
                risk_level="L2",
            )
        else:
            await self.notifier.notify(
                incident_id=incident_id,
                title=f"[自愈验证失败-已回滚升级人工] Incident #{incident_id}",
                body=f"详情：{exec_res}",
                risk_level="L2",
            )

        finalize_postmortem_and_learn(incident_id, db=self.db)
        return self.db.get_incident(incident_id) or {}

    async def handle_approval(
        self,
        action_record_id: int,
        *,
        approved: bool,
        operator: str = "sre-admin",
        comment: str = "",
    ) -> dict[str, Any]:
        """Process human-in-the-loop approval or rejection for a pending L3 action."""
        action_rec = self.db.get_remediation_action(action_record_id)
        if not action_rec:
            raise ValueError(f"Remediation action #{action_record_id} not found")
        if action_rec["status"] != "pending_approval":
            raise ValueError(
                f"Action #{action_record_id} is in status '{action_rec['status']}', not pending_approval"
            )

        incident_id = action_rec["incident_id"]
        incident = self.db.get_incident(incident_id) or {}

        if not approved:
            self.db.update_remediation_action(
                action_record_id,
                status="rejected",
                approved_by=operator,
                approval_comment=comment or "人工拒绝高危变更",
            )
            self.db.update_incident(incident_id, status="rejected")
            self.db.log_audit(
                actor=operator,
                event_type="l3_approval_rejected",
                incident_id=incident_id,
                risk_level=action_rec["risk_level"],
                detail={
                    "action_record_id": action_record_id,
                    "action_id": action_rec["action_id"],
                    "comment": comment,
                },
            )
            finalize_postmortem_and_learn(incident_id, db=self.db)
            return self.db.get_incident(incident_id) or {}

        # Approved by human SRE -> execute with full verification & rollback guard
        self.db.update_remediation_action(
            action_record_id,
            status="approved",
            approved_by=operator,
            approval_comment=comment or "SRE 审批通过执行",
        )
        self.db.log_audit(
            actor=operator,
            event_type="l3_approval_granted",
            incident_id=incident_id,
            risk_level=action_rec["risk_level"],
            detail={
                "action_record_id": action_record_id,
                "action_id": action_rec["action_id"],
                "target": action_rec["target"],
                "comment": comment,
            },
        )

        refreshed = self.db.get_remediation_action(action_record_id) or action_rec
        exec_res = await self.remediator.execute_action(refreshed)

        if exec_res.get("success"):
            mttr = _elapsed_seconds(incident.get("created_at"))
            self.db.update_incident(
                incident_id,
                status="resolved",
                resolved_at=utc_now_iso(),
                mttr_seconds=mttr,
            )
            await self.notifier.notify(
                incident_id=incident_id,
                title=f"[L3 审批自愈完成] Incident #{incident_id} {incident.get('title', '')}",
                body=(
                    f"审批人：{operator}\n"
                    f"执行结果：{exec_res.get('execution_output')}\n"
                    f"恢复验证：{exec_res.get('verification_output')}\n"
                    f"MTTR：{mttr}s"
                ),
                risk_level="L3",
            )
        finalize_postmortem_and_learn(incident_id, db=self.db)
        return self.db.get_incident(incident_id) or {}
