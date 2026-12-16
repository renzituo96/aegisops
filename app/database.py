"""Lightweight SQLite persistence layer for AegisOps."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import get_settings


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    alertname TEXT NOT NULL,
    service TEXT NOT NULL,
    instance TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    description TEXT NOT NULL,
    labels_json TEXT NOT NULL,
    annotations_json TEXT NOT NULL,
    incident_id INTEGER,
    deduplicated INTEGER NOT NULL DEFAULT 0,
    received_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint);
CREATE INDEX IF NOT EXISTS idx_alerts_incident_id ON alerts(incident_id);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    alertname TEXT NOT NULL,
    service TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 1,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    diagnosed_at TEXT,
    resolved_at TEXT,
    mttd_seconds REAL,
    mttr_seconds REAL,
    rca_json TEXT,
    diagnostic_trace_json TEXT,
    matched_runbooks_json TEXT,
    recommended_action TEXT,
    risk_level TEXT,
    postmortem_md TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_fingerprint ON incidents(fingerprint);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

CREATE TABLE IF NOT EXISTS remediation_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    action_id TEXT NOT NULL,
    target TEXT NOT NULL,
    params_json TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    status TEXT NOT NULL,
    policy_reason TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by TEXT,
    approval_comment TEXT,
    execution_output TEXT,
    verification_output TEXT,
    rollback_output TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_actions_incident_id ON remediation_actions(incident_id);
CREATE INDEX IF NOT EXISTS idx_actions_status ON remediation_actions(status);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    risk_level TEXT,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_incident_id ON audit_logs(incident_id);

CREATE TABLE IF NOT EXISTS knowledge_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_incident_id INTEGER,
    alertname TEXT NOT NULL,
    title TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    remediation_action TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class Database:
    """Thread-safe SQLite database helper."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or get_settings().db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.init_schema()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        with self.connection() as conn:
            conn.executescript(SCHEMA_SQL)

    def log_audit(
        self,
        actor: str,
        event_type: str,
        detail: dict[str, Any],
        incident_id: int | None = None,
        risk_level: str | None = None,
    ) -> int:
        now = utc_now_iso()
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_logs (incident_id, actor, event_type, risk_level, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    actor,
                    event_type,
                    risk_level,
                    json.dumps(detail, ensure_ascii=False),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def insert_alert(
        self,
        *,
        fingerprint: str,
        alertname: str,
        service: str,
        instance: str,
        severity: str,
        status: str,
        summary: str,
        description: str,
        labels: dict[str, Any],
        annotations: dict[str, Any],
        incident_id: int | None,
        deduplicated: bool,
    ) -> int:
        now = utc_now_iso()
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    fingerprint, alertname, service, instance, severity, status,
                    summary, description, labels_json, annotations_json,
                    incident_id, deduplicated, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fingerprint,
                    alertname,
                    service,
                    instance,
                    severity,
                    status,
                    summary,
                    description,
                    json.dumps(labels, ensure_ascii=False),
                    json.dumps(annotations, ensure_ascii=False),
                    incident_id,
                    1 if deduplicated else 0,
                    now,
                ),
            )
            return int(cur.lastrowid)

    def create_incident(
        self,
        *,
        fingerprint: str,
        title: str,
        alertname: str,
        service: str,
        severity: str,
        status: str = "open",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents (
                    fingerprint, title, alertname, service, severity, status,
                    alert_count, suppressed_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?)
                """,
                (fingerprint, title, alertname, service, severity, status, now, now),
            )
            incident_id = int(cur.lastrowid)
        return self.get_incident(incident_id) or {}

    def find_active_incident_by_fingerprint(
        self, fingerprint: str, window_seconds: int
    ) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM incidents
                WHERE fingerprint = ?
                  AND status NOT IN ('resolved', 'rejected')
                ORDER BY id DESC
                LIMIT 1
                """,
                (fingerprint,),
            ).fetchone()
            if not row:
                return None
            rec = self._deserialize_incident(dict(row))
            created = parse_iso(rec["created_at"])
            if created is not None:
                elapsed = (datetime.now(timezone.utc) - created).total_seconds()
                if elapsed <= window_seconds:
                    return rec
            return None

    def find_recent_active_incident_for_service(
        self, service: str, window_seconds: int = 120
    ) -> dict[str, Any] | None:
        """Used for cross-alert storm correlation on the same service."""
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM incidents
                WHERE service = ?
                  AND status NOT IN ('resolved', 'rejected')
                ORDER BY id DESC
                LIMIT 5
                """,
                (service,),
            ).fetchall()
            now = datetime.now(timezone.utc)
            for r in rows:
                rec = self._deserialize_incident(dict(r))
                created = parse_iso(rec["created_at"])
                if created and (now - created).total_seconds() <= window_seconds:
                    return rec
            return None

    def increment_incident_alerts(
        self, incident_id: int, suppressed: bool = True
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connection() as conn:
            conn.execute(
                """
                UPDATE incidents
                SET alert_count = alert_count + 1,
                    suppressed_count = suppressed_count + ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (1 if suppressed else 0, now, incident_id),
            )
        return self.get_incident(incident_id)

    def update_incident(self, incident_id: int, **fields: Any) -> dict[str, Any] | None:
        if not fields:
            return self.get_incident(incident_id)
        serialized: dict[str, Any] = {"updated_at": utc_now_iso()}
        json_cols = {"rca_json", "diagnostic_trace_json", "matched_runbooks_json"}
        for k, v in fields.items():
            if k in json_cols and not isinstance(v, (str, type(None))):
                serialized[k] = json.dumps(v, ensure_ascii=False)
            else:
                serialized[k] = v
        assignments = ", ".join(f"{col} = ?" for col in serialized)
        values = list(serialized.values()) + [incident_id]
        with self.connection() as conn:
            conn.execute(f"UPDATE incidents SET {assignments} WHERE id = ?", values)
        return self.get_incident(incident_id)

    def get_incident(self, incident_id: int) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            if not row:
                return None
            inc = self._deserialize_incident(dict(row))
            actions = conn.execute(
                "SELECT * FROM remediation_actions WHERE incident_id = ? ORDER BY id DESC",
                (incident_id,),
            ).fetchall()
            inc["actions"] = [self._deserialize_action(dict(a)) for a in actions]
            alerts = conn.execute(
                "SELECT * FROM alerts WHERE incident_id = ? ORDER BY id DESC LIMIT 30",
                (incident_id,),
            ).fetchall()
            inc["alerts"] = [self._deserialize_alert(dict(a)) for a in alerts]
            return inc

    def list_incidents(self, limit: int = 50, status: str | None = None) -> list[dict[str, Any]]:
        with self.connection() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE status = ? ORDER BY id DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            results = []
            for r in rows:
                inc = self._deserialize_incident(dict(r))
                actions = conn.execute(
                    "SELECT * FROM remediation_actions WHERE incident_id = ? ORDER BY id DESC",
                    (inc["id"],),
                ).fetchall()
                inc["actions"] = [self._deserialize_action(dict(a)) for a in actions]
                results.append(inc)
            return results

    def create_remediation_action(
        self,
        *,
        incident_id: int,
        action_id: str,
        target: str,
        params: dict[str, Any],
        risk_level: str,
        status: str,
        policy_reason: str,
        requested_by: str = "rca-agent",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO remediation_actions (
                    incident_id, action_id, target, params_json, risk_level,
                    status, policy_reason, requested_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    action_id,
                    target,
                    json.dumps(params, ensure_ascii=False),
                    risk_level,
                    status,
                    policy_reason,
                    requested_by,
                    now,
                    now,
                ),
            )
            rec_id = int(cur.lastrowid)
        return self.get_remediation_action(rec_id) or {}

    def update_remediation_action(self, rec_id: int, **fields: Any) -> dict[str, Any] | None:
        if not fields:
            return self.get_remediation_action(rec_id)
        fields["updated_at"] = utc_now_iso()
        assignments = ", ".join(f"{col} = ?" for col in fields)
        values = list(fields.values()) + [rec_id]
        with self.connection() as conn:
            conn.execute(
                f"UPDATE remediation_actions SET {assignments} WHERE id = ?", values
            )
        return self.get_remediation_action(rec_id)

    def get_remediation_action(self, rec_id: int) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM remediation_actions WHERE id = ?", (rec_id,)
            ).fetchone()
            return self._deserialize_action(dict(row)) if row else None

    def list_pending_approvals(self) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT ra.*, i.title AS incident_title, i.alertname, i.severity
                FROM remediation_actions ra
                JOIN incidents i ON ra.incident_id = i.id
                WHERE ra.status = 'pending_approval'
                ORDER BY ra.id DESC
                """
            ).fetchall()
            return [self._deserialize_action(dict(r)) for r in rows]

    def get_recent_actions_for_target(
        self, target: str, action_id: str | None = None, within_seconds: int = 900
    ) -> list[dict[str, Any]]:
        with self.connection() as conn:
            if action_id:
                rows = conn.execute(
                    """
                    SELECT * FROM remediation_actions
                    WHERE target = ? AND action_id = ?
                    ORDER BY id DESC LIMIT 20
                    """,
                    (target, action_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM remediation_actions
                    WHERE target = ?
                    ORDER BY id DESC LIMIT 20
                    """,
                    (target,),
                ).fetchall()
        now = datetime.now(timezone.utc)
        out = []
        for r in rows:
            item = self._deserialize_action(dict(r))
            ts = parse_iso(item["created_at"])
            if ts and (now - ts).total_seconds() <= within_seconds:
                out.append(item)
        return out

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["detail"] = json.loads(d.pop("detail_json") or "{}")
                except json.JSONDecodeError:
                    d["detail"] = {}
                out.append(d)
            return out

    def save_knowledge_entry(
        self,
        *,
        source_incident_id: int,
        alertname: str,
        title: str,
        root_cause: str,
        remediation_action: str,
        summary: str,
    ) -> int:
        now = utc_now_iso()
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO knowledge_entries (
                    source_incident_id, alertname, title, root_cause,
                    remediation_action, summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    source_incident_id,
                    alertname,
                    title,
                    root_cause,
                    remediation_action,
                    summary,
                    now,
                ),
            )
            return int(cur.lastrowid)

    def list_knowledge_entries(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM knowledge_entries ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_dashboard_metrics(self) -> dict[str, Any]:
        with self.connection() as conn:
            total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            dedup_alerts = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE deduplicated = 1"
            ).fetchone()[0]
            total_incidents = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            active_incidents = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status NOT IN ('resolved', 'rejected')"
            ).fetchone()[0]
            resolved_incidents = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status = 'resolved'"
            ).fetchone()[0]
            pending_approvals = conn.execute(
                "SELECT COUNT(*) FROM remediation_actions WHERE status = 'pending_approval'"
            ).fetchone()[0]
            avg_mttd = conn.execute(
                "SELECT AVG(mttd_seconds) FROM incidents WHERE mttd_seconds IS NOT NULL"
            ).fetchone()[0]
            avg_mttr = conn.execute(
                "SELECT AVG(mttr_seconds) FROM incidents WHERE mttr_seconds IS NOT NULL"
            ).fetchone()[0]
            l2_attempts = conn.execute(
                """
                SELECT COUNT(*) FROM remediation_actions
                WHERE risk_level = 'L2' AND status IN ('verified', 'failed', 'rolled_back')
                """
            ).fetchone()[0]
            l2_successes = conn.execute(
                """
                SELECT COUNT(*) FROM remediation_actions
                WHERE risk_level = 'L2' AND status = 'verified'
                """
            ).fetchone()[0]
            l3_blocked = conn.execute(
                """
                SELECT COUNT(*) FROM remediation_actions
                WHERE risk_level = 'L3'
                """
            ).fetchone()[0]
            risk_rows = conn.execute(
                "SELECT COALESCE(risk_level, 'L1') AS rl, COUNT(*) AS cnt FROM incidents GROUP BY rl"
            ).fetchall()
            risk_dist = {"L1": 0, "L2": 0, "L3": 0}
            for r in risk_rows:
                key = str(r["rl"]).upper()
                if key in risk_dist:
                    risk_dist[key] = int(r["cnt"])

        noise_reduction = (
            round((dedup_alerts / total_alerts) * 100.0, 1) if total_alerts > 0 else 0.0
        )
        auto_rate = (
            round((l2_successes / l2_attempts) * 100.0, 1) if l2_attempts > 0 else 0.0
        )
        return {
            "total_alerts_received": total_alerts,
            "deduplicated_alerts": dedup_alerts,
            "noise_reduction_rate": noise_reduction,
            "total_incidents": total_incidents,
            "active_incidents": active_incidents,
            "resolved_incidents": resolved_incidents,
            "pending_approvals": pending_approvals,
            "avg_mttd_seconds": round(float(avg_mttd or 0.0), 2),
            "avg_mttr_seconds": round(float(avg_mttr or 0.0), 2),
            "auto_remediation_attempts": l2_attempts,
            "auto_remediation_successes": l2_successes,
            "auto_remediation_rate": auto_rate,
            "l3_blocked_count": l3_blocked,
            "risk_distribution": risk_dist,
        }

    def reset_demo_data(self) -> None:
        """Clear runtime operational tables for clean interview demo reruns."""
        with self.connection() as conn:
            conn.executescript(
                """
                DELETE FROM alerts;
                DELETE FROM remediation_actions;
                DELETE FROM audit_logs;
                DELETE FROM knowledge_entries;
                DELETE FROM incidents;
                """
            )

    @staticmethod
    def _deserialize_incident(row: dict[str, Any]) -> dict[str, Any]:
        for src, dst in (
            ("rca_json", "rca"),
            ("diagnostic_trace_json", "diagnostic_trace"),
            ("matched_runbooks_json", "matched_runbooks"),
        ):
            raw = row.pop(src, None)
            if raw:
                try:
                    row[dst] = json.loads(raw)
                except json.JSONDecodeError:
                    row[dst] = None
            else:
                row[dst] = [] if dst != "rca" else None
        return row

    @staticmethod
    def _deserialize_action(row: dict[str, Any]) -> dict[str, Any]:
        raw = row.pop("params_json", "{}")
        try:
            row["params"] = json.loads(raw or "{}")
        except json.JSONDecodeError:
            row["params"] = {}
        return row

    @staticmethod
    def _deserialize_alert(row: dict[str, Any]) -> dict[str, Any]:
        for src, dst in (("labels_json", "labels"), ("annotations_json", "annotations")):
            raw = row.pop(src, "{}")
            try:
                row[dst] = json.loads(raw or "{}")
            except json.JSONDecodeError:
                row[dst] = {}
        row["deduplicated"] = bool(row.get("deduplicated"))
        return row


_db_instance: Database | None = None


def get_db() -> Database:
    global _db_instance
    if _db_instance is None:
        _db_instance = Database()
    return _db_instance


def set_db(db: Database | None) -> None:
    """Allow overriding global DB instance in tests."""
    global _db_instance
    _db_instance = db
