"""Task 6 & 19: Bounded, SQLite-backed concurrent EventQueueManager with retry, dead-letter & backpressure."""

from __future__ import annotations

import json
import os
import queue
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from monitoring.event_schema import SecurityEvent, utc_now_iso

ROOT = Path(__file__).resolve().parent.parent


class BackpressureError(RuntimeError):
    """Raised when incoming events exceed configured MAX_QUEUE_SIZE."""


def init_monitoring_event_tables(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS monitoring_events (
                    event_id TEXT PRIMARY KEY,
                    content_hash TEXT UNIQUE NOT NULL,
                    source_type TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    source_record_id TEXT,
                    event_timestamp TEXT NOT NULL,
                    ingestion_timestamp TEXT NOT NULL,
                    event_category TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    host_identifier TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    username TEXT,
                    event_message TEXT NOT NULL,
                    normalized_features_json TEXT NOT NULL,
                    raw_event_reference TEXT,
                    processing_status TEXT NOT NULL,
                    data_provenance_json TEXT NOT NULL,
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    detection_outcome TEXT,
                    detection_json TEXT,
                    latency_ms REAL DEFAULT 0.0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_mon_ev_ts ON monitoring_events(event_timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_mon_ev_status ON monitoring_events(processing_status);
                CREATE INDEX IF NOT EXISTS idx_mon_ev_sev ON monitoring_events(severity);
                """
            )


class EventQueueManager:
    """Bounded worker-backed processing queue with persistence, retries, dead-lettering, and SSE listeners."""

    def __init__(
        self,
        processor_fn: Callable[[SecurityEvent], Dict[str, Any]],
        db_path: Optional[Path] = None,
        max_queue_size: Optional[int] = None,
        num_workers: Optional[int] = None,
        max_retries: int = 2,
    ) -> None:
        self.processor_fn = processor_fn
        self.db_path = db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))
        self.max_queue_size = max_queue_size or int(os.getenv("MAX_QUEUE_SIZE", "1000"))
        self.num_workers = max(1, num_workers or int(os.getenv("MONITOR_WORKERS", "2")))
        self.max_retries = max_retries

        init_monitoring_event_tables(self.db_path)
        self._q: queue.Queue[SecurityEvent] = queue.Queue(maxsize=self.max_queue_size)
        self._stop_evt = threading.Event()
        self._lock = threading.Lock()
        self._workers: List[threading.Thread] = []
        self._listeners: List[queue.Queue[Dict[str, Any]]] = []
        self._metrics: Dict[str, Any] = {
            "enqueued_total": 0,
            "duplicates_skipped": 0,
            "backpressure_rejected": 0,
            "succeeded_total": 0,
            "failed_total": 0,
            "dead_letter_total": 0,
            "latencies_ms": [],
            "started_at": utc_now_iso(),
        }

    def start_workers(self) -> None:
        with self._lock:
            if any(t.is_alive() for t in self._workers):
                return
            self._stop_evt.clear()
            self._workers = []
            for idx in range(self.num_workers):
                t = threading.Thread(target=self._worker_loop, name=f"mon-worker-{idx}", daemon=True)
                t.start()
                self._workers.append(t)

    def shutdown(self, timeout: float = 5.0) -> None:
        self._stop_evt.set()
        for t in list(self._workers):
            if t.is_alive():
                t.join(timeout=timeout / max(len(self._workers), 1))
        self._workers = []

    def subscribe_sse(self) -> queue.Queue[Dict[str, Any]]:
        q_sub: queue.Queue[Dict[str, Any]] = queue.Queue(maxsize=200)
        with self._lock:
            self._listeners.append(q_sub)
        return q_sub

    def unsubscribe_sse(self, q_sub: queue.Queue[Dict[str, Any]]) -> None:
        with self._lock:
            if q_sub in self._listeners:
                self._listeners.remove(q_sub)

    def _notify_listeners(self, payload: Dict[str, Any]) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for q_sub in listeners:
            try:
                q_sub.put_nowait(payload)
            except queue.Full:
                pass

    def enqueue(self, events: List[SecurityEvent]) -> Dict[str, int]:
        """Validate capacity, persist queued records (deduplicating by content_hash), and queue for workers."""
        init_monitoring_event_tables(self.db_path)
        if events and self._q.full():
            with self._lock:
                self._metrics["backpressure_rejected"] += 1
            raise BackpressureError(f"Event queue full ({self.max_queue_size}/{self.max_queue_size}); apply backpressure.")
        self.start_workers()

        enqueued = 0
        duplicates = 0
        now_iso = utc_now_iso()

        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.execute("PRAGMA busy_timeout = 5000")
            with conn:
                for ev in events:
                    if self._q.full():
                        with self._lock:
                            self._metrics["backpressure_rejected"] += 1
                        raise BackpressureError(f"Event queue full ({self.max_queue_size}/{self.max_queue_size}); apply backpressure.")

                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO monitoring_events (
                            event_id, content_hash, source_type, source_name, source_record_id,
                            event_timestamp, ingestion_timestamp, event_category, event_type, severity,
                            host_identifier, source_ip, destination_ip, username, event_message,
                            normalized_features_json, raw_event_reference, processing_status,
                            data_provenance_json, is_demo, retry_count, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, 0, ?, ?)
                        """,
                        (
                            ev.event_id,
                            ev.content_hash,
                            ev.source_type,
                            ev.source_name,
                            ev.source_record_id,
                            ev.event_timestamp,
                            ev.ingestion_timestamp,
                            ev.event_category,
                            ev.event_type,
                            ev.severity,
                            ev.host_identifier,
                            ev.source_ip,
                            ev.destination_ip,
                            ev.username,
                            ev.event_message,
                            json.dumps(ev.normalized_features, default=str),
                            ev.raw_event_reference,
                            json.dumps(ev.data_provenance, default=str),
                            1 if ev.is_demo else 0,
                            now_iso,
                            now_iso,
                        ),
                    )
                    if cur.rowcount == 0:
                        duplicates += 1
                        continue
                    try:
                        self._q.put_nowait(ev)
                        enqueued += 1
                    except queue.Full:
                        conn.execute("UPDATE monitoring_events SET processing_status='failed', last_error='Queue full' WHERE event_id=?", (ev.event_id,))
                        with self._lock:
                            self._metrics["backpressure_rejected"] += 1
                        raise BackpressureError(f"Event queue full ({self.max_queue_size}); apply backpressure.")

        with self._lock:
            self._metrics["enqueued_total"] += enqueued
            self._metrics["duplicates_skipped"] += duplicates

        return {"enqueued": enqueued, "duplicates_skipped": duplicates, "queue_depth": self._q.qsize()}

    def _update_status(
        self,
        event_id: str,
        status: str,
        *,
        retry_count: int = 0,
        last_error: Optional[str] = None,
        detection_outcome: Optional[str] = None,
        detection: Optional[Dict[str, Any]] = None,
        latency_ms: float = 0.0,
    ) -> None:
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.execute("PRAGMA busy_timeout = 5000")
            with conn:
                conn.execute(
                    """
                    UPDATE monitoring_events
                    SET processing_status=?, retry_count=?, last_error=?, detection_outcome=?,
                        detection_json=?, latency_ms=?, updated_at=?
                    WHERE event_id=?
                    """,
                    (
                        status,
                        retry_count,
                        last_error,
                        detection_outcome,
                        json.dumps(detection, default=str) if detection is not None else None,
                        round(latency_ms, 2),
                        utc_now_iso(),
                        event_id,
                    ),
                )

    def _worker_loop(self) -> None:
        while not self._stop_evt.is_set():
            try:
                ev = self._q.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                self._process_one(ev, attempt=0)
            finally:
                self._q.task_done()

    def _process_one(self, ev: SecurityEvent, attempt: int) -> None:
        t0 = time.perf_counter()
        self._update_status(ev.event_id, "processing", retry_count=attempt)
        try:
            out = self.processor_fn(ev)
            lat = (time.perf_counter() - t0) * 1000.0
            det_outcome = out.get("overall_outcome")
            self._update_status(
                ev.event_id,
                "succeeded",
                retry_count=attempt,
                detection_outcome=det_outcome,
                detection=out,
                latency_ms=lat,
            )
            with self._lock:
                self._metrics["succeeded_total"] += 1
                self._metrics["latencies_ms"].append(lat)
                self._metrics["latencies_ms"] = self._metrics["latencies_ms"][-200:]
            self._notify_listeners(
                {
                    "event_id": ev.event_id,
                    "source_type": ev.source_type,
                    "source_name": ev.source_name,
                    "event_timestamp": ev.event_timestamp,
                    "event_category": ev.event_category,
                    "event_type": ev.event_type,
                    "severity": ev.severity,
                    "source_ip": ev.source_ip,
                    "event_message": ev.event_message[:180],
                    "detection_outcome": det_outcome,
                    "mode": ev.data_provenance.get("mode", "DEMO" if ev.is_demo else "LIVE"),
                    "is_demo": ev.is_demo,
                    "latency_ms": round(lat, 2),
                }
            )
        except Exception as exc:
            lat = (time.perf_counter() - t0) * 1000.0
            err_msg = f"{type(exc).__name__}: {exc}"
            if attempt < self.max_retries:
                self._update_status(ev.event_id, "retryable", retry_count=attempt + 1, last_error=err_msg, latency_ms=lat)
                self._process_one(ev, attempt=attempt + 1)
            else:
                self._update_status(ev.event_id, "dead_letter", retry_count=attempt, last_error=err_msg, latency_ms=lat)
                with self._lock:
                    self._metrics["failed_total"] += 1
                    self._metrics["dead_letter_total"] += 1

    def flush(self, timeout: float = 15.0) -> None:
        """Wait until queued events finish processing (used cleanly in tests and manual scans)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._q.unfinished_tasks == 0:
                return
            time.sleep(0.05)

    def stats(self) -> Dict[str, Any]:
        init_monitoring_event_tables(self.db_path)
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            counts = {
                row[0]: row[1]
                for row in conn.execute("SELECT processing_status, count(*) FROM monitoring_events GROUP BY processing_status").fetchall()
            }
        with self._lock:
            lats = list(self._metrics["latencies_ms"])
            mean_lat = round(sum(lats) / len(lats), 2) if lats else 0.0
            return {
                "queue_depth": self._q.qsize(),
                "max_queue_size": self.max_queue_size,
                "workers": self.num_workers,
                "enqueued_total": self._metrics["enqueued_total"],
                "duplicates_skipped": self._metrics["duplicates_skipped"],
                "backpressure_rejected": self._metrics["backpressure_rejected"],
                "succeeded_total": self._metrics["succeeded_total"],
                "failed_total": self._metrics["failed_total"],
                "dead_letter_total": self._metrics["dead_letter_total"],
                "mean_processing_latency_ms": mean_lat,
                "db_status_counts": counts,
            }
