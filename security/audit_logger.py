"""Persistent SQLite security audit logging with automatic secret redaction and retention cleanup."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from security.input_validation import redact_secrets

ROOT = Path(__file__).resolve().parent.parent
_AUDIT_LOCK = threading.RLock()


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    return db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_audit_table(db_path: Optional[Path] = None) -> None:
    target = _resolve_db(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with _AUDIT_LOCK, closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS security_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    method TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sec_audit_ts ON security_audit_logs(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_sec_audit_type ON security_audit_logs(event_type, ts DESC);
                CREATE INDEX IF NOT EXISTS idx_sec_audit_actor ON security_audit_logs(actor, ts DESC);
                """
            )


def log_security_event(
    *,
    event_type: str,
    actor: str = "anonymous",
    role: str = "none",
    client_ip: str = "127.0.0.1",
    endpoint: str = "",
    method: str = "",
    status_code: int = 200,
    outcome: str = "success",
    details: Optional[Dict[str, Any]] = None,
    db_path: Optional[Path] = None,
) -> None:
    """Persist a sanitized security audit event to SQLite."""
    target = _resolve_db(db_path)
    init_audit_table(target)
    safe_details_str = redact_secrets(json.dumps(details or {}, ensure_ascii=True, default=str))
    safe_actor = redact_secrets(str(actor or "anonymous"))[:128]
    safe_endpoint = redact_secrets(str(endpoint or ""))[:256]
    with _AUDIT_LOCK, closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO security_audit_logs
                (ts, event_type, actor, role, client_ip, endpoint, method, status_code, outcome, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_now_iso(),
                    str(event_type)[:64],
                    safe_actor,
                    str(role or "none")[:64],
                    str(client_ip or "127.0.0.1")[:64],
                    safe_endpoint,
                    str(method or "")[:16],
                    int(status_code),
                    str(outcome)[:32],
                    safe_details_str[:4000],
                ),
            )


def list_security_audit_logs(
    *,
    limit: int = 50,
    offset: int = 0,
    event_type: Optional[str] = None,
    actor: Optional[str] = None,
    outcome: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    target = _resolve_db(db_path)
    init_audit_table(target)
    safe_limit = max(1, min(500, int(limit)))
    safe_offset = max(0, int(offset))
    filter_args = (event_type, event_type, actor, actor, outcome, outcome)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        total = int(
            conn.execute(
                """
                SELECT count(*) FROM security_audit_logs
                WHERE (? IS NULL OR event_type = ?)
                  AND (? IS NULL OR actor = ?)
                  AND (? IS NULL OR outcome = ?)
                """,
                filter_args,
            ).fetchone()[0]
        )
        rows = conn.execute(
            """
            SELECT * FROM security_audit_logs
            WHERE (? IS NULL OR event_type = ?)
              AND (? IS NULL OR actor = ?)
              AND (? IS NULL OR outcome = ?)
            ORDER BY id DESC LIMIT ? OFFSET ?
            """,
            (*filter_args, safe_limit, safe_offset),
        ).fetchall()
    items = []
    for r in rows:
        item = dict(r)
        try:
            item["details"] = json.loads(item.pop("details_json", "{}") or "{}")
        except json.JSONDecodeError:
            item["details"] = {}
        items.append(item)
    return {"total": total, "limit": safe_limit, "offset": safe_offset, "items": items}


def prune_audit_logs(
    *,
    retention_days: int = 90,
    max_rows: int = 50_000,
    db_path: Optional[Path] = None,
) -> int:
    target = _resolve_db(db_path)
    init_audit_table(target)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(retention_days)))).isoformat()
    with _AUDIT_LOCK, closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            cur1 = conn.execute("DELETE FROM security_audit_logs WHERE ts < ?", (cutoff,))
            deleted = int(cur1.rowcount or 0)
            total = int(conn.execute("SELECT count(*) FROM security_audit_logs").fetchone()[0])
            if total > max_rows:
                cur2 = conn.execute(
                    """
                    DELETE FROM security_audit_logs WHERE id IN (
                        SELECT id FROM security_audit_logs ORDER BY id ASC LIMIT ?
                    )
                    """,
                    (total - max_rows,),
                )
                deleted += int(cur2.rowcount or 0)
    return deleted
