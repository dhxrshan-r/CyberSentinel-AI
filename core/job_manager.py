"""Persistent SQLite-backed durable background job manager with cooperative cancellation, executor shutdown & restart recovery."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from database.maintenance import configure_sqlite_connection
from security.input_validation import redact_secrets

ROOT = Path(__file__).resolve().parent.parent
TERMINAL_STATUSES = {"completed", "failed", "cancelled", "interrupted"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class DurableJobManager:
    """Manages long-running async jobs with persistent SQLite state, bounded executor, cooperative cancellation, and shutdown."""

    def __init__(self, db_path: Optional[Path] = None, max_workers: int = 3) -> None:
        self.db_path = db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))
        self.max_workers = max(1, int(max_workers))
        self._lock = threading.RLock()
        self._cancel_flags: Dict[str, threading.Event] = {}
        self._futures: Dict[str, Future] = {}
        self._shutdown_evt = threading.Event()
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="cs-job")
        self._init_table()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=20)
        return configure_sqlite_connection(conn, enable_wal=False)

    def _init_table(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS background_jobs (
                        job_id TEXT PRIMARY KEY,
                        job_type TEXT NOT NULL,
                        idempotency_key TEXT DEFAULT '',
                        status TEXT NOT NULL,
                        progress_percent INTEGER NOT NULL DEFAULT 0,
                        logs_json TEXT NOT NULL DEFAULT '[]',
                        result_json TEXT,
                        error TEXT,
                        created_by TEXT DEFAULT 'system',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        finished_at TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_jobs_status_upd ON background_jobs(status, updated_at DESC);
                    CREATE INDEX IF NOT EXISTS idx_jobs_idemp ON background_jobs(idempotency_key, status);
                    """
                )

    def reconcile_interrupted_jobs(self) -> int:
        """Mark leftover in-progress jobs from prior terminated processes cleanly as interrupted."""
        self._init_table()
        now_iso = _utc_now_iso()
        with self._lock, closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE background_jobs
                    SET status='interrupted',
                        error='Process restarted before job finished',
                        finished_at=?,
                        updated_at=?
                    WHERE status IN ('queued', 'running')
                    """,
                    (now_iso, now_iso),
                )
                return int(cur.rowcount or 0)

    def is_cancelled(self, job_id: str) -> bool:
        if self._shutdown_evt.is_set():
            return True
        with self._lock:
            evt = self._cancel_flags.get(job_id)
            return bool(evt and evt.is_set())

    def start_job(
        self,
        job_type: str,
        fn: Callable[..., Any],
        *,
        idempotency_key: str = "",
        created_by: str = "system",
    ) -> Dict[str, Any]:
        if self._shutdown_evt.is_set():
            raise RuntimeError("Job manager is shutting down; cannot accept new jobs.")
        self._init_table()
        if idempotency_key:
            with self._lock, closing(self._connect()) as conn:
                existing = conn.execute(
                    """
                    SELECT job_id, job_type, status, progress_percent FROM background_jobs
                    WHERE idempotency_key=? AND status IN ('queued', 'running')
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (idempotency_key,),
                ).fetchone()
                if existing:
                    return {
                        "job_id": existing["job_id"],
                        "job_type": existing["job_type"],
                        "status": existing["status"],
                        "progress_percent": existing["progress_percent"],
                        "deduplicated": True,
                    }

        job_id = f"job_{uuid.uuid4().hex[:12]}"
        now_iso = _utc_now_iso()
        init_logs = [f"[{now_iso}] Queued {job_type} job ({job_id})"]
        cancel_evt = threading.Event()
        with self._lock:
            if self._shutdown_evt.is_set():
                raise RuntimeError("Job manager is shutting down; cannot accept new jobs.")
            self._cancel_flags[job_id] = cancel_evt
            with closing(self._connect()) as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO background_jobs
                        (job_id, job_type, idempotency_key, status, progress_percent, logs_json, created_by, created_at, updated_at)
                        VALUES (?, ?, ?, 'queued', 0, ?, ?, ?, ?)
                        """,
                        (job_id, job_type, idempotency_key, json.dumps(init_logs), created_by, now_iso, now_iso),
                    )

        def _progress(msg: str, pct: Optional[int] = None) -> None:
            if cancel_evt.is_set() or self._shutdown_evt.is_set():
                raise InterruptedError("Job cancelled before/during checkpoint")
            ts = _utc_now_iso()
            safe_msg = redact_secrets(str(msg))
            with self._lock:
                if cancel_evt.is_set() or self._shutdown_evt.is_set():
                    raise InterruptedError("Job cancelled")
                with closing(self._connect()) as conn:
                    row = conn.execute("SELECT progress_percent, logs_json, status FROM background_jobs WHERE job_id=?", (job_id,)).fetchone()
                    if not row or row["status"] in TERMINAL_STATUSES:
                        return
                    logs = json.loads(row["logs_json"] or "[]")
                    logs.append(f"[{ts}] {safe_msg}")
                    new_pct = max(0, min(100, int(pct))) if pct is not None else int(row["progress_percent"] or 0)
                    with conn:
                        conn.execute(
                            """
                            UPDATE background_jobs
                            SET progress_percent=?, logs_json=?, updated_at=?
                            WHERE job_id=? AND status NOT IN ('cancelled','completed','failed','interrupted')
                            """,
                            (new_pct, json.dumps(logs[-100:]), ts, job_id),
                        )

        def _runner() -> None:
            # Check cancellation BEFORE running queued work
            if cancel_evt.is_set() or self._shutdown_evt.is_set():
                return
            ts_start = _utc_now_iso()
            with self._lock:
                if cancel_evt.is_set() or self._shutdown_evt.is_set():
                    return
                with closing(self._connect()) as conn:
                    row = conn.execute("SELECT status, logs_json FROM background_jobs WHERE job_id=?", (job_id,)).fetchone()
                    if not row or row["status"] in TERMINAL_STATUSES:
                        return
                    logs = json.loads(row["logs_json"] or "[]")
                    logs.append(f"[{ts_start}] Started {job_type} execution")
                    with conn:
                        cur = conn.execute(
                            """
                            UPDATE background_jobs
                            SET status='running', logs_json=?, updated_at=?
                            WHERE job_id=? AND status='queued'
                            """,
                            (json.dumps(logs[-100:]), ts_start, job_id),
                        )
                        if cur.rowcount == 0:
                            return

            try:
                res = fn(_progress)
                if cancel_evt.is_set() or self._shutdown_evt.is_set():
                    return
                ts = _utc_now_iso()
                with self._lock:
                    if cancel_evt.is_set() or self._shutdown_evt.is_set():
                        return
                    with closing(self._connect()) as conn:
                        row = conn.execute("SELECT logs_json, status FROM background_jobs WHERE job_id=?", (job_id,)).fetchone()
                        if not row or row["status"] in TERMINAL_STATUSES:
                            return
                        logs = json.loads(row["logs_json"] or "[]")
                        logs.append(f"[{ts}] Completed {job_type}")
                        with conn:
                            conn.execute(
                                """
                                UPDATE background_jobs
                                SET status='completed', progress_percent=100, result_json=?, logs_json=?, finished_at=?, updated_at=?
                                WHERE job_id=? AND status='running'
                                """,
                                (json.dumps(res, default=str), json.dumps(logs[-100:]), ts, ts, job_id),
                            )
            except Exception as exc:
                ts = _utc_now_iso()
                safe_err = redact_secrets(f"{type(exc).__name__}: {exc}")
                with self._lock:
                    # If shutting down or DB already removed after cancellation, do not write stale rows
                    if self._shutdown_evt.is_set() and cancel_evt.is_set():
                        return
                    if not self.db_path.exists():
                        return
                    with closing(self._connect()) as conn:
                        row = conn.execute("SELECT logs_json, status FROM background_jobs WHERE job_id=?", (job_id,)).fetchone()
                        if not row or row["status"] in TERMINAL_STATUSES:
                            return
                        logs = json.loads(row["logs_json"] or "[]")
                        logs.append(f"[{ts}] FAILED: {safe_err}")
                        status = "cancelled" if cancel_evt.is_set() else "failed"
                        with conn:
                            conn.execute(
                                """
                                UPDATE background_jobs
                                SET status=?, error=?, logs_json=?, finished_at=?, updated_at=?
                                WHERE job_id=? AND status NOT IN ('cancelled','completed','failed','interrupted')
                                """,
                                (status, safe_err, json.dumps(logs[-100:]), ts, ts, job_id),
                            )

        fut = self._executor.submit(_runner)
        with self._lock:
            self._futures[job_id] = fut
            # Prune completed future references to avoid unbounded growth
            for k in [k for k, v in self._futures.items() if v.done()]:
                if k != job_id:
                    self._futures.pop(k, None)
                    self._cancel_flags.pop(k, None)
        return {"job_id": job_id, "job_type": job_type, "status": "queued", "progress_percent": 0, "deduplicated": False}

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        self._init_table()
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM background_jobs WHERE job_id=?", (job_id,)).fetchone()
        if not row:
            return None
        return self._serialize_row(row)

    def list_jobs(self, limit: int = 50, status: Optional[str] = None) -> List[Dict[str, Any]]:
        self._init_table()
        safe_limit = max(1, min(200, int(limit)))
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT * FROM background_jobs
                WHERE (? IS NULL OR status = ?)
                ORDER BY created_at DESC LIMIT ?
                """,
                (status, status, safe_limit),
            ).fetchall()
        return [self._serialize_row(r) for r in rows]

    def cancel_job(self, job_id: str, wait_timeout: float = 0.0) -> Optional[Dict[str, Any]]:
        self._init_table()
        ts = _utc_now_iso()
        fut: Optional[Future] = None
        with self._lock:
            evt = self._cancel_flags.get(job_id)
            if evt:
                evt.set()
            fut = self._futures.get(job_id)
            if fut is not None:
                fut.cancel()
            with closing(self._connect()) as conn:
                row = conn.execute("SELECT * FROM background_jobs WHERE job_id=?", (job_id,)).fetchone()
                if not row:
                    return None
                if row["status"] in TERMINAL_STATUSES:
                    return self._serialize_row(row)
                logs = json.loads(row["logs_json"] or "[]")
                logs.append(f"[{ts}] Job cancelled by operator")
                with conn:
                    conn.execute(
                        """
                        UPDATE background_jobs
                        SET status='cancelled', error='Cancelled by operator', logs_json=?, finished_at=?, updated_at=?
                        WHERE job_id=? AND status NOT IN ('cancelled','completed','failed','interrupted')
                        """,
                        (json.dumps(logs[-100:]), ts, ts, job_id),
                    )
                updated = conn.execute("SELECT * FROM background_jobs WHERE job_id=?", (job_id,)).fetchone()
                res = self._serialize_row(updated)
        if wait_timeout > 0 and fut is not None:
            try:
                fut.result(timeout=wait_timeout)
            except Exception:
                pass
        return res

    def wait_for_job(self, job_id: str, timeout: float = 5.0) -> None:
        with self._lock:
            fut = self._futures.get(job_id)
        if fut is not None:
            try:
                fut.result(timeout=timeout)
            except Exception:
                pass

    def shutdown(self, wait: bool = True, cancel_pending: bool = True) -> None:
        """Signal cooperative cancellation to active jobs, wait for running threads, and shut down executor."""
        self._shutdown_evt.set()
        with self._lock:
            for evt in self._cancel_flags.values():
                evt.set()
            if cancel_pending:
                for fut in self._futures.values():
                    fut.cancel()
            futs = list(self._futures.values())
        self._executor.shutdown(wait=wait, cancel_futures=cancel_pending)
        if wait:
            for fut in futs:
                try:
                    fut.result(timeout=2.0)
                except Exception:
                    pass
        with self._lock:
            self._futures.clear()

    @staticmethod
    def _serialize_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["logs"] = json.loads(d.pop("logs_json", "[]") or "[]")
        raw_res = d.pop("result_json", None)
        d["result"] = json.loads(raw_res) if raw_res else None
        return d
