"""Task 15: Persistent Alert Management with cooldown deduplication, severity filter, ack & opt-in notification."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from monitoring.event_schema import redact_sensitive_text, utc_now_iso

ROOT = Path(__file__).resolve().parent.parent


def init_alerts_table(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS monitoring_alerts (
                    alert_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    detection_source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    evidence_summary TEXT NOT NULL,
                    detection_timestamp TEXT NOT NULL,
                    investigation_status TEXT NOT NULL,
                    acknowledgement_status TEXT NOT NULL,
                    acknowledged_by TEXT,
                    acknowledged_at TEXT,
                    ack_comment TEXT,
                    recommended_action TEXT NOT NULL,
                    approval_required INTEGER NOT NULL DEFAULT 1,
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    cooldown_until TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alert_fp ON monitoring_alerts(fingerprint);
                CREATE INDEX IF NOT EXISTS idx_alert_sev ON monitoring_alerts(severity);
                """
            )


class AlertManager:
    """Manages persistent alerts, cooldowns, acknowledgements, and optional disabled-by-default webhooks."""

    def __init__(self, db_path: Optional[Path] = None, cooldown_seconds: Optional[int] = None) -> None:
        self.db_path = db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))
        self.cooldown_seconds = cooldown_seconds or int(os.getenv("ALERT_COOLDOWN_SECONDS", "300"))
        init_alerts_table(self.db_path)

    def create_alert(
        self,
        *,
        incident_id: str,
        detection_source: str,
        severity: str,
        evidence_summary: str,
        investigation_status: str = "Detected",
        recommended_action: str = "Inspect telemetry and verify containment recommendations",
        approval_required: bool = True,
        is_demo: bool = False,
    ) -> Optional[Dict[str, Any]]:
        init_alerts_table(self.db_path)
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        cooldown_iso = (now_dt + timedelta(seconds=self.cooldown_seconds)).isoformat()
        fp = hashlib.sha256(f"{incident_id}:{detection_source}:{severity}".encode("utf-8")).hexdigest()[:24]
        clean_summary = redact_sensitive_text(evidence_summary)[:500]

        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                # Duplicate + cooldown guard
                existing = conn.execute(
                    "SELECT alert_id, cooldown_until FROM monitoring_alerts WHERE fingerprint=? ORDER BY detection_timestamp DESC LIMIT 1",
                    (fp,),
                ).fetchone()
                if existing and str(existing["cooldown_until"]) > now_iso:
                    return None

                alert_id = f"alt_{uuid.uuid4().hex[:12]}"
                conn.execute(
                    """
                    INSERT INTO monitoring_alerts (
                        alert_id, incident_id, fingerprint, detection_source, severity,
                        evidence_summary, detection_timestamp, investigation_status,
                        acknowledgement_status, recommended_action, approval_required,
                        is_demo, cooldown_until
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Unacknowledged', ?, ?, ?, ?)
                    """,
                    (
                        alert_id,
                        incident_id,
                        fp,
                        detection_source,
                        severity,
                        clean_summary,
                        now_iso,
                        investigation_status,
                        recommended_action,
                        1 if approval_required else 0,
                        1 if is_demo else 0,
                        cooldown_iso,
                    ),
                )

        alert_obj = {
            "alert_id": alert_id,
            "incident_id": incident_id,
            "detection_source": detection_source,
            "severity": severity,
            "evidence_summary": clean_summary,
            "detection_timestamp": now_iso,
            "investigation_status": investigation_status,
            "acknowledgement_status": "Unacknowledged",
            "recommended_action": recommended_action,
            "approval_required": approval_required,
            "is_demo": is_demo,
        }
        self._maybe_notify_webhook(alert_obj)
        return alert_obj

    def _maybe_notify_webhook(self, alert_obj: Dict[str, Any]) -> None:
        # Strictly disabled by default; never includes raw credentials or log lines
        enabled = os.getenv("ALERT_WEBHOOK_ENABLED", "false").lower() == "true"
        url = os.getenv("ALERT_WEBHOOK_URL", "").strip()
        if not enabled or not url.startswith("https://"):
            return
        try:
            requests.post(
                url,
                json={
                    "alert_id": alert_obj["alert_id"],
                    "incident_id": alert_obj["incident_id"],
                    "severity": alert_obj["severity"],
                    "detection_source": alert_obj["detection_source"],
                    "is_demo": alert_obj["is_demo"],
                },
                timeout=2.5,
            )
        except Exception:
            pass

    def acknowledge(self, alert_id: str, analyst_id: str, comment: str = "") -> Dict[str, Any]:
        init_alerts_table(self.db_path)
        ts = utc_now_iso()
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                row = conn.execute("SELECT * FROM monitoring_alerts WHERE alert_id=?", (alert_id,)).fetchone()
                if not row:
                    raise KeyError(f"Alert '{alert_id}' not found")
                conn.execute(
                    """
                    UPDATE monitoring_alerts
                    SET acknowledgement_status='Acknowledged', acknowledged_by=?, acknowledged_at=?, ack_comment=?
                    WHERE alert_id=?
                    """,
                    (analyst_id, ts, redact_sensitive_text(comment)[:300], alert_id),
                )
        return {
            "alert_id": alert_id,
            "acknowledgement_status": "Acknowledged",
            "acknowledged_by": analyst_id,
            "acknowledged_at": ts,
            "ack_comment": comment,
        }

    def list_alerts(self, severity: Optional[str] = None, ack_status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        init_alerts_table(self.db_path)
        sql = "SELECT * FROM monitoring_alerts"
        clauses = []
        params: list[Any] = []
        if severity:
            clauses.append("severity=?")
            params.append(severity)
        if ack_status:
            clauses.append("acknowledgement_status=?")
            params.append(ack_status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY detection_timestamp DESC LIMIT ?"
        params.append(limit)
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, params).fetchall()
        return [
            {
                "alert_id": r["alert_id"],
                "incident_id": r["incident_id"],
                "detection_source": r["detection_source"],
                "severity": r["severity"],
                "evidence_summary": r["evidence_summary"],
                "detection_timestamp": r["detection_timestamp"],
                "investigation_status": r["investigation_status"],
                "acknowledgement_status": r["acknowledgement_status"],
                "acknowledged_by": r["acknowledged_by"],
                "acknowledged_at": r["acknowledged_at"],
                "recommended_action": r["recommended_action"],
                "approval_required": bool(r["approval_required"]),
                "is_demo": bool(r["is_demo"]),
            }
            for r in rows
        ]
