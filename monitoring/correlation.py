"""Task 9: Stateful Incident Correlation Engine with duplicate prevention and analyst-controlled lifecycle."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from monitoring.event_schema import SecurityEvent, utc_now_iso

ROOT = Path(__file__).resolve().parent.parent
VALID_LIFECYCLE_STATES = {
    "Detected",
    "Investigating",
    "Awaiting approval",
    "Under review",
    "Resolved",
    "Dismissed",
}


def init_correlation_tables(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS correlated_incidents (
                    incident_id TEXT PRIMARY KEY,
                    fingerprint TEXT UNIQUE NOT NULL,
                    event_category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    detection_outcome TEXT NOT NULL,
                    source_key TEXT NOT NULL,
                    host_identifier TEXT,
                    lifecycle_status TEXT NOT NULL,
                    event_ids_json TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 1,
                    investigation_id TEXT,
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_corr_fp ON correlated_incidents(fingerprint);
                CREATE INDEX IF NOT EXISTS idx_corr_status ON correlated_incidents(lifecycle_status);
                """
            )


class CorrelationEngine:
    """Groups related security events within configurable correlation windows without duplicate alerts."""

    def __init__(self, db_path: Optional[Path] = None, window_seconds: Optional[int] = None) -> None:
        self.db_path = db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))
        self.window_seconds = window_seconds or int(os.getenv("INCIDENT_CORRELATION_WINDOW_SECONDS", "300"))
        self._corr_lock = threading.RLock()
        init_correlation_tables(self.db_path)
        self._last_checked_db = str(self.db_path)

    def correlate(self, event: SecurityEvent, detection: Dict[str, Any]) -> Dict[str, Any]:
        """Group event into an active correlation bucket; returns incident record + trigger decision."""
        with self._corr_lock:
            return self._correlate_locked(event, detection)

    def _correlate_locked(self, event: SecurityEvent, detection: Dict[str, Any]) -> Dict[str, Any]:
        dt = datetime.fromisoformat(event.event_timestamp.replace("Z", "+00:00"))
        bucket = int(dt.timestamp()) // max(60, self.window_seconds)
        src_key = event.source_ip or event.username or event.source_name
        host_key = event.host_identifier or "local"
        outcome = str(detection.get("overall_outcome") or "known_benign")

        fp_raw = json.dumps([event.event_category, src_key, host_key, bucket, 1 if event.is_demo else 0], sort_keys=True)
        fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()[:24]
        now_iso = utc_now_iso()

        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.row_factory = sqlite3.Row
            with conn:
                row = conn.execute("SELECT * FROM correlated_incidents WHERE fingerprint=?", (fingerprint,)).fetchone()
                if row:
                    ev_ids = json.loads(row["event_ids_json"])
                    new_count = int(row["event_count"])
                    if event.event_id not in ev_ids:
                        ev_ids.append(event.event_id)
                        new_count += 1
                    ev_ids_trimmed = ev_ids[-200:]
                    # Escalate severity/outcome if new event is suspicious or unknown anomaly
                    sev_rank = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
                    cur_sev = row["severity"]
                    new_sev = event.severity if sev_rank.get(event.severity, 1) > sev_rank.get(cur_sev, 1) else cur_sev
                    if outcome in {"known_suspicious", "anomalous_unknown"} and sev_rank.get(new_sev, 1) < 3:
                        new_sev = "High"
                    cur_outcome = outcome if outcome in {"known_suspicious", "anomalous_unknown"} else row["detection_outcome"]
                    conn.execute(
                        """
                        UPDATE correlated_incidents
                        SET event_ids_json=?, event_count=?, severity=?, detection_outcome=?, last_seen=?, updated_at=?
                        WHERE incident_id=?
                        """,
                        (json.dumps(ev_ids_trimmed), new_count, new_sev, cur_outcome, event.event_timestamp, now_iso, row["incident_id"]),
                    )
                    return {
                        "incident_id": row["incident_id"],
                        "fingerprint": fingerprint,
                        "is_new_incident": False,
                        "event_count": new_count,
                        "severity": new_sev,
                        "detection_outcome": cur_outcome,
                        "lifecycle_status": row["lifecycle_status"],
                        "investigation_id": row["investigation_id"],
                    }

                inc_id = f"inc_{uuid.uuid4().hex[:12]}"
                init_sev = event.severity
                if outcome in {"known_suspicious", "anomalous_unknown"} and init_sev in {"Info", "Low"}:
                    init_sev = "High"
                conn.execute(
                    """
                    INSERT INTO correlated_incidents (
                        incident_id, fingerprint, event_category, severity, detection_outcome,
                        source_key, host_identifier, lifecycle_status, event_ids_json, event_count,
                        investigation_id, is_demo, first_seen, last_seen, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'Detected', ?, 1, NULL, ?, ?, ?, ?)
                    """,
                    (
                        inc_id,
                        fingerprint,
                        event.event_category,
                        init_sev,
                        outcome,
                        src_key,
                        host_key,
                        json.dumps([event.event_id]),
                        1 if event.is_demo else 0,
                        event.event_timestamp,
                        event.event_timestamp,
                        now_iso,
                    ),
                )
                return {
                    "incident_id": inc_id,
                    "fingerprint": fingerprint,
                    "is_new_incident": True,
                    "event_count": 1,
                    "severity": init_sev,
                    "detection_outcome": outcome,
                    "lifecycle_status": "Detected",
                    "investigation_id": None,
                }

    def attach_investigation(self, incident_id: str, investigation_id: str, lifecycle_status: str = "Investigating") -> None:
        if lifecycle_status not in VALID_LIFECYCLE_STATES:
            lifecycle_status = "Investigating"
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            with conn:
                conn.execute(
                    "UPDATE correlated_incidents SET investigation_id=?, lifecycle_status=?, updated_at=? WHERE incident_id=?",
                    (investigation_id, lifecycle_status, utc_now_iso(), incident_id),
                )

    def update_lifecycle(self, incident_id: str, new_status: str, analyst_id: Optional[str] = None) -> None:
        """Update lifecycle; Resolved/Dismissed require an explicit analyst_id (never auto-resolved)."""
        if new_status not in VALID_LIFECYCLE_STATES:
            raise ValueError(f"Unsupported lifecycle state '{new_status}'")
        if new_status in {"Resolved", "Dismissed"} and not analyst_id:
            raise PermissionError("Resolved/Dismissed lifecycle transitions require an authorized analyst decision.")
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            with conn:
                conn.execute(
                    "UPDATE correlated_incidents SET lifecycle_status=?, updated_at=? WHERE incident_id=?",
                    (new_status, utc_now_iso(), incident_id),
                )

    def list_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        init_correlation_tables(self.db_path)
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM correlated_incidents ORDER BY last_seen DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "incident_id": r["incident_id"],
                "fingerprint": r["fingerprint"],
                "event_category": r["event_category"],
                "severity": r["severity"],
                "detection_outcome": r["detection_outcome"],
                "source_key": r["source_key"],
                "host_identifier": r["host_identifier"],
                "lifecycle_status": r["lifecycle_status"],
                "event_ids": json.loads(r["event_ids_json"]),
                "event_count": r["event_count"],
                "investigation_id": r["investigation_id"],
                "is_demo": bool(r["is_demo"]),
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]
