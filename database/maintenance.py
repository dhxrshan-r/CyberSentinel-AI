"""SQLite WAL configuration, busy timeout, write retry, diagnostics, and dry-run retention cleanup."""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, TypeVar

ROOT = Path(__file__).resolve().parent.parent
T = TypeVar("T")


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    return db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def configure_sqlite_connection(conn: sqlite3.Connection, *, enable_wal: bool = True) -> sqlite3.Connection:
    """Apply safe concurrency and integrity PRAGMAs to a SQLite connection."""
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA temp_store = MEMORY")
    if enable_wal:
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.OperationalError:
            pass
    return conn


def open_sqlite(db_path: Optional[Path] = None, *, enable_wal: bool = False) -> sqlite3.Connection:
    target = _resolve_db(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=20)
    return configure_sqlite_connection(conn, enable_wal=enable_wal)


def run_write_with_retry(
    db_path: Optional[Path],
    fn: Callable[[sqlite3.Connection], T],
    *,
    max_retries: int = 5,
    base_delay_s: float = 0.02,
) -> T:
    """Execute a transactional write callback with bounded backoff on SQLite lock contention."""
    target = _resolve_db(db_path)
    last_exc: Optional[Exception] = None
    for attempt in range(max_retries):
        try:
            with closing(open_sqlite(target, enable_wal=False)) as conn:
                with conn:
                    return fn(conn)
        except sqlite3.OperationalError as exc:
            last_exc = exc
            if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                raise
            time.sleep(base_delay_s * (2 ** attempt))
    raise RuntimeError(f"SQLite write failed after {max_retries} attempts: {last_exc}")


def get_database_status(db_path: Optional[Path] = None) -> Dict[str, Any]:
    target = _resolve_db(db_path)
    if not target.exists():
        return {"exists": False, "path": str(target)}
    wal_path = Path(str(target) + "-wal")
    shm_path = Path(str(target) + "-shm")
    with closing(open_sqlite(target, enable_wal=False)) as conn:
        journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
        sync_mode = conn.execute("PRAGMA synchronous").fetchone()[0]
        busy_ms = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        fk_on = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        quick_check = conn.execute("PRAGMA quick_check").fetchone()[0]
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        indexes = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        row_counts: Dict[str, int] = {}
        for tbl in tables:
            try:
                row_counts[tbl] = int(conn.execute(f'SELECT count(*) FROM "{tbl}"').fetchone()[0])
            except Exception:
                row_counts[tbl] = -1
        migrations = []
        if "schema_migrations" in tables:
            migrations = [
                dict(r)
                for r in conn.execute("SELECT version, description, applied_at FROM schema_migrations ORDER BY version").fetchall()
            ]
    def _safe_bytes(p: Path) -> int:
        try:
            return p.stat().st_size
        except OSError:
            return 0

    db_bytes = _safe_bytes(target)
    return {
        "exists": True,
        "path": str(target),
        "size_bytes": db_bytes,
        "size_mb": round(db_bytes / (1024 * 1024), 4),
        "wal_bytes": _safe_bytes(wal_path),
        "shm_bytes": _safe_bytes(shm_path),
        "pragmas": {
            "journal_mode": journal,
            "synchronous": sync_mode,
            "busy_timeout_ms": busy_ms,
            "foreign_keys": fk_on,
        },
        "quick_check": quick_check,
        "table_count": len(tables),
        "index_count": len(indexes),
        "indexes": indexes,
        "row_counts": row_counts,
        "migrations": migrations,
    }


def cleanup_retention(
    db_path: Optional[Path] = None,
    *,
    event_days: int = 90,
    audit_days: int = 90,
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Identify or prune stale operational telemetry while preserving validated incidents and approvals."""
    target = _resolve_db(db_path)
    now_dt = datetime.now(timezone.utc)
    ev_cutoff = (now_dt - timedelta(days=max(1, int(event_days)))).isoformat()
    au_cutoff = (now_dt - timedelta(days=max(1, int(audit_days)))).isoformat()
    now_iso = now_dt.isoformat()

    summary: Dict[str, Any] = {"dry_run": dry_run, "candidates": {}, "deleted": {}}
    with closing(open_sqlite(target, enable_wal=False)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}

        def _handle(tbl: str, sql_count: str, sql_del: str, params: tuple) -> None:
            if tbl not in tables:
                return
            cnt = int(conn.execute(sql_count, params).fetchone()[0])
            summary["candidates"][tbl] = cnt
            if not dry_run and cnt > 0:
                with conn:
                    cur = conn.execute(sql_del, params)
                    summary["deleted"][tbl] = int(cur.rowcount or 0)
            else:
                summary["deleted"][tbl] = 0

        _handle(
            "monitoring_events",
            "SELECT count(*) FROM monitoring_events WHERE processing_status='processed' AND created_at < ?",
            "DELETE FROM monitoring_events WHERE processing_status='processed' AND created_at < ?",
            (ev_cutoff,),
        )
        _handle(
            "security_audit_logs",
            "SELECT count(*) FROM security_audit_logs WHERE ts < ?",
            "DELETE FROM security_audit_logs WHERE ts < ?",
            (au_cutoff,),
        )
        _handle(
            "user_sessions",
            "SELECT count(*) FROM user_sessions WHERE expires_at < ?",
            "DELETE FROM user_sessions WHERE expires_at < ?",
            (now_iso,),
        )
    return summary
