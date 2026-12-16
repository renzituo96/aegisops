"""Alert ingestion, fingerprinting, deduplication, and alert-storm suppression."""

from __future__ import annotations

import hashlib
from typing import Any

from app.config import Settings, get_settings
from app.database import Database, get_db, utc_now_iso
from app.models import AlertItem, AlertmanagerWebhookPayload


class AlertIngestor:
    """Ingests Alertmanager webhook payloads and collapses noisy duplicate alerts."""

    def __init__(self, db: Database | None = None, settings: Settings | None = None) -> None:
        self.db = db or get_db()
        self.settings = settings or get_settings()

    @staticmethod
    def compute_fingerprint(
        alertname: str, service: str, instance: str, category: str = ""
    ) -> str:
        raw = f"{alertname}|{service}|{instance}|{category}".lower().encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:16]

    def ingest_webhook(self, payload: AlertmanagerWebhookPayload) -> dict[str, Any]:
        alerts = payload.alerts or []
        if not alerts and payload.commonLabels:
            alerts = [
                AlertItem(
                    status=payload.status,
                    labels=dict(payload.commonLabels),
                    annotations=dict(payload.commonAnnotations),
                )
            ]

        new_incident_ids: list[int] = []
        affected_incident_ids: list[int] = []
        deduplicated_count = 0

        for item in alerts:
            labels = {**payload.commonLabels, **item.labels}
            annotations = {**payload.commonAnnotations, **item.annotations}
            alertname = labels.get("alertname", "UnknownAlert")
            service = labels.get("service", labels.get("job", "demo-app"))
            instance = labels.get("instance", f"{service}:8001")
            severity = labels.get("severity", "warning").lower()
            category = labels.get("category", "general")
            status = (item.status or payload.status or "firing").lower()
            summary = annotations.get("summary") or f"{alertname} on {service}"
            description = annotations.get("description") or summary

            # Allow alert storm synthetic alerts to group by storm_group if present
            storm_group = labels.get("storm_group")
            fp_key_instance = storm_group if storm_group else instance
            fingerprint = item.fingerprint or self.compute_fingerprint(
                alertname, service, fp_key_instance, category
            )

            if status == "resolved":
                existing = self.db.find_active_incident_by_fingerprint(
                    fingerprint, self.settings.alert_dedup_window_seconds * 4
                )
                inc_id = existing["id"] if existing else None
                self.db.insert_alert(
                    fingerprint=fingerprint,
                    alertname=alertname,
                    service=service,
                    instance=instance,
                    severity=severity,
                    status="resolved",
                    summary=summary,
                    description=description,
                    labels=labels,
                    annotations=annotations,
                    incident_id=inc_id,
                    deduplicated=bool(existing),
                )
                if existing and existing["status"] in ("open", "diagnosing"):
                    self.db.update_incident(
                        existing["id"], status="resolved", resolved_at=utc_now_iso()
                    )
                    self.db.log_audit(
                        actor="alertmanager",
                        event_type="alert_auto_resolved",
                        incident_id=existing["id"],
                        detail={"alertname": alertname, "fingerprint": fingerprint},
                    )
                continue

            # 1) Exact fingerprint deduplication within suppression window
            existing = self.db.find_active_incident_by_fingerprint(
                fingerprint, self.settings.alert_dedup_window_seconds
            )
            if existing:
                deduplicated_count += 1
                self.db.insert_alert(
                    fingerprint=fingerprint,
                    alertname=alertname,
                    service=service,
                    instance=instance,
                    severity=severity,
                    status=status,
                    summary=summary,
                    description=description,
                    labels=labels,
                    annotations=annotations,
                    incident_id=existing["id"],
                    deduplicated=True,
                )
                self.db.increment_incident_alerts(existing["id"], suppressed=True)
                if existing["id"] not in affected_incident_ids:
                    affected_incident_ids.append(existing["id"])
                continue

            # 2) Secondary storm correlation (e.g., derivative warnings during an active service incident)
            if labels.get("correlate_service") == "true" or storm_group:
                related = self.db.find_recent_active_incident_for_service(
                    service, window_seconds=120
                )
                if related:
                    deduplicated_count += 1
                    self.db.insert_alert(
                        fingerprint=fingerprint,
                        alertname=alertname,
                        service=service,
                        instance=instance,
                        severity=severity,
                        status=status,
                        summary=summary,
                        description=description,
                        labels=labels,
                        annotations=annotations,
                        incident_id=related["id"],
                        deduplicated=True,
                    )
                    self.db.increment_incident_alerts(related["id"], suppressed=True)
                    if related["id"] not in affected_incident_ids:
                        affected_incident_ids.append(related["id"])
                    continue

            # 3) Create a brand-new incident for diagnosis
            incident = self.db.create_incident(
                fingerprint=fingerprint,
                title=summary,
                alertname=alertname,
                service=service,
                severity=severity,
                status="open",
            )
            inc_id = incident["id"]
            self.db.insert_alert(
                fingerprint=fingerprint,
                alertname=alertname,
                service=service,
                instance=instance,
                severity=severity,
                status=status,
                summary=summary,
                description=description,
                labels=labels,
                annotations=annotations,
                incident_id=inc_id,
                deduplicated=False,
            )
            self.db.log_audit(
                actor="alert-ingestor",
                event_type="incident_created",
                incident_id=inc_id,
                detail={
                    "alertname": alertname,
                    "service": service,
                    "severity": severity,
                    "fingerprint": fingerprint,
                },
            )
            new_incident_ids.append(inc_id)
            affected_incident_ids.append(inc_id)

        if deduplicated_count > 0 and affected_incident_ids:
            self.db.log_audit(
                actor="alert-ingestor",
                event_type="alerts_deduplicated",
                incident_id=affected_incident_ids[0],
                detail={
                    "suppressed_count": deduplicated_count,
                    "total_batch": len(alerts),
                    "affected_incidents": affected_incident_ids,
                },
            )

        return {
            "received_alerts": len(alerts),
            "new_incident_ids": new_incident_ids,
            "affected_incident_ids": affected_incident_ids,
            "deduplicated_count": deduplicated_count,
        }
