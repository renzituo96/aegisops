"""Optional IM Webhook Notifier (Feishu / DingTalk / WeCom / Generic)."""

from __future__ import annotations

from typing import Any

import httpx

from app.config import Settings, get_settings
from app.database import Database, get_db


class Notifier:
    """Dispatches formatted incident alerts and L3 approval notices to IM webhooks."""

    def __init__(self, db: Database | None = None, settings: Settings | None = None) -> None:
        self.db = db or get_db()
        self.settings = settings or get_settings()

    async def notify(
        self,
        *,
        incident_id: int,
        title: str,
        body: str,
        risk_level: str = "L1",
    ) -> bool:
        hook_type = self.settings.notify_webhook_type
        url = self.settings.notify_webhook_url.strip()

        if hook_type == "none" or not url:
            self.db.log_audit(
                actor="notifier",
                event_type="notification_recorded_console_only",
                incident_id=incident_id,
                risk_level=risk_level,
                detail={"channel": "web_console", "title": title},
            )
            return False

        payload = self._build_payload(hook_type, title, body)
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.post(url, json=payload)
                ok = 200 <= resp.status_code < 300
        except Exception as exc:
            self.db.log_audit(
                actor="notifier",
                event_type="notification_failed",
                incident_id=incident_id,
                risk_level=risk_level,
                detail={"channel": hook_type, "error": str(exc)},
            )
            return False

        self.db.log_audit(
            actor="notifier",
            event_type="notification_sent" if ok else "notification_failed",
            incident_id=incident_id,
            risk_level=risk_level,
            detail={"channel": hook_type, "title": title},
        )
        return ok

    @staticmethod
    def _build_payload(hook_type: str, title: str, body: str) -> dict[str, Any]:
        text = f"【AegisOps】{title}\n{body}"
        if hook_type == "feishu":
            return {"msg_type": "text", "content": {"text": text}}
        if hook_type == "dingtalk":
            return {"msgtype": "markdown", "markdown": {"title": title, "text": f"### {title}\n{body}"}}
        if hook_type == "wecom":
            return {"msgtype": "markdown", "markdown": {"content": f"### {title}\n{body}"}}
        return {"source": "aegisops", "title": title, "body": body}
