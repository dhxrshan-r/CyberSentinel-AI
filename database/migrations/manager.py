"""Non-destructive idempotent SQLite schema & index migrations."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from database.maintenance import _resolve_db, configure_sqlite_connection

MIGRATION_INDEXES: List[Tuple[str, str, str]] = [
    ("events", "idx_events_ts", "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC)"),
    ("audit", "idx_audit_incident_ts", "CREATE INDEX IF NOT EXISTS idx_audit_incident_ts ON audit(incident, ts DESC)"),
    ("monitoring_events", "idx_mon_ev_sev_ts", "CREATE INDEX IF NOT EXISTS idx_mon_ev_sev_ts ON monitoring_events(severity, event_timestamp DESC)"),
    ("monitoring_events", "idx_mon_ev_src_ts", "CREATE INDEX IF NOT EXISTS idx_mon_ev_src_ts ON monitoring_events(source_type, event_timestamp DESC)"),
    ("monitoring_events", "idx_mon_ev_status_upd", "CREATE INDEX IF NOT EXISTS idx_mon_ev_status_upd ON monitoring_events(processing_status, updated_at DESC)"),
    ("monitoring_alerts", "idx_alert_sev_ts", "CREATE INDEX IF NOT EXISTS idx_alert_sev_ts ON monitoring_alerts(severity, detection_timestamp DESC)"),
    ("monitoring_alerts", "idx_alert_ack_ts", "CREATE INDEX IF NOT EXISTS idx_alert_ack_ts ON monitoring_alerts(acknowledgement_status, detection_timestamp DESC)"),
    ("correlated_incidents", "idx_corr_status_seen", "CREATE INDEX IF NOT EXISTS idx_corr_status_seen ON correlated_incidents(lifecycle_status, last_seen DESC)"),
    ("investigations", "idx_inv_status_upd", "CREATE INDEX IF NOT EXISTS idx_inv_status_upd ON investigations(status, updated_at DESC)"),
    ("investigations", "idx_inv_inc", "CREATE INDEX IF NOT EXISTS idx_inv_inc ON investigations(incident_id)"),
    ("approvals", "idx_appr_status_exp", "CREATE INDEX IF NOT EXISTS idx_appr_status_exp ON approvals(status, expires_at)"),
    ("approvals", "idx_appr_inv", "CREATE INDEX IF NOT EXISTS idx_appr_inv ON approvals(investigation_id, status)"),
    ("analyst_feedback", "idx_fb_inc", "CREATE INDEX IF NOT EXISTS idx_fb_inc ON analyst_feedback(incident_id, created_at DESC)"),
]


def apply_migrations(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Enable WAL/busy_timeout PRAGMAs and create all safe composite indexes on present tables."""
    target = _resolve_db(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    created_indexes: List[str] = []
    skipped_tables: List[str] = []

    with closing(sqlite3.connect(target, timeout=20)) as conn:
        configure_sqlite_connection(conn, enable_wal=True)
        existing_tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    description TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )
                """
            )
            for tbl, idx_name, ddl in MIGRATION_INDEXES:
                if tbl in existing_tables:
                    conn.execute(ddl)
                    created_indexes.append(idx_name)
                else:
                    skipped_tables.append(tbl)
            conn.execute("ANALYZE")
            conn.execute(
                """
                INSERT OR REPLACE INTO schema_migrations(version, description, applied_at)
                VALUES (?, ?, ?)
                """,
                (
                    "001_phase7_wal_and_composite_indexes",
                    f"WAL mode + {len(created_indexes)} composite query indexes",
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
    return {
        "db_path": str(target),
        "created_or_verified_indexes": created_indexes,
        "skipped_missing_tables": sorted(set(skipped_tables)),
    }


def get_applied_migrations(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    target = _resolve_db(db_path)
    if not target.exists():
        return []
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        has_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
        ).fetchone()
        if not has_tbl:
            return []
        return [
            dict(r)
            for r in conn.execute("SELECT version, description, applied_at FROM schema_migrations ORDER BY version").fetchall()
        ]
