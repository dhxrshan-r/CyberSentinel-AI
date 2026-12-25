"""Task 13: Configurable, mutex-guarded Continuous Monitoring Scheduler with persisted configuration."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from monitoring.event_schema import utc_now_iso

ROOT = Path(__file__).resolve().parent.parent


def init_scheduler_config_table(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_config (
                    config_id INTEGER PRIMARY KEY CHECK (config_id = 1),
                    enabled INTEGER NOT NULL DEFAULT 0,
                    interval_seconds INTEGER NOT NULL DEFAULT 30,
                    windows_channels_json TEXT NOT NULL,
                    log_files_json TEXT NOT NULL,
                    last_successful_collection TEXT,
                    last_error TEXT,
                    updated_at TEXT NOT NULL
                )
                """
            )


class MonitoringScheduler:
    """Single-instance polling scheduler supporting start, stop, pause, resume, and manual scan."""

    def __init__(
        self,
        poll_fn: Callable[[List[str], List[str]], Dict[str, Any]],
        db_path: Optional[Path] = None,
    ) -> None:
        self.poll_fn = poll_fn
        self.db_path = db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))
        self._state_lock = threading.Lock()
        self._poll_lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._pause_evt = threading.Event()
        self._thread: Optional[threading.Thread] = None

        init_scheduler_config_table(self.db_path)
        self._ensure_default_config()
        self._runtime_status = "running" if self.get_config()["enabled"] else "stopped"
        if self.get_config()["enabled"]:
            self.start()

    def _ensure_default_config(self) -> None:
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            row = conn.execute("SELECT config_id FROM monitoring_config WHERE config_id=1").fetchone()
            if not row:
                default_enabled = 1 if os.getenv("MONITORING_ENABLED", "false").lower() == "true" else 0
                default_interval = max(5, int(os.getenv("MONITOR_INTERVAL_SECONDS", "30")))
                default_channels = ["Application", "System"]
                default_files: List[str] = []
                with conn:
                    conn.execute(
                        """
                        INSERT INTO monitoring_config(
                            config_id, enabled, interval_seconds, windows_channels_json,
                            log_files_json, last_successful_collection, last_error, updated_at
                        ) VALUES (1, ?, ?, ?, ?, NULL, NULL, ?)
                        """,
                        (default_enabled, default_interval, json.dumps(default_channels), json.dumps(default_files), utc_now_iso()),
                    )

    def get_config(self) -> Dict[str, Any]:
        init_scheduler_config_table(self.db_path)
        self._ensure_default_config()
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.row_factory = sqlite3.Row
            r = conn.execute("SELECT * FROM monitoring_config WHERE config_id=1").fetchone()
        return {
            "enabled": bool(r["enabled"]),
            "interval_seconds": int(r["interval_seconds"]),
            "windows_channels": json.loads(r["windows_channels_json"]),
            "log_files": json.loads(r["log_files_json"]),
            "last_successful_collection": r["last_successful_collection"],
            "last_error": r["last_error"],
            "updated_at": r["updated_at"],
        }

    def update_config(
        self,
        *,
        enabled: Optional[bool] = None,
        interval_seconds: Optional[int] = None,
        windows_channels: Optional[List[str]] = None,
        log_files: Optional[List[str]] = None,
        last_successful_collection: Optional[str] = None,
        last_error: Optional[str] = None,
        clear_error: bool = False,
    ) -> Dict[str, Any]:
        cur = self.get_config()
        new_en = cur["enabled"] if enabled is None else bool(enabled)
        new_iv = cur["interval_seconds"] if interval_seconds is None else max(5, min(3600, int(interval_seconds)))
        new_ch = cur["windows_channels"] if windows_channels is None else list(windows_channels)
        new_lf = cur["log_files"] if log_files is None else list(log_files)
        new_last = last_successful_collection or cur["last_successful_collection"]
        new_err = None if clear_error else (last_error if last_error is not None else cur["last_error"])

        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            with conn:
                conn.execute(
                    """
                    UPDATE monitoring_config
                    SET enabled=?, interval_seconds=?, windows_channels_json=?, log_files_json=?,
                        last_successful_collection=?, last_error=?, updated_at=?
                    WHERE config_id=1
                    """,
                    (1 if new_en else 0, new_iv, json.dumps(new_ch), json.dumps(new_lf), new_last, new_err, utc_now_iso()),
                )
        return self.get_config()

    def manual_scan(self) -> Dict[str, Any]:
        if not self._poll_lock.acquire(blocking=False):
            return {"skipped": True, "reason": "Collection already in progress."}
        try:
            cfg = self.get_config()
            out = self.poll_fn(cfg["windows_channels"], cfg["log_files"])
            self.update_config(last_successful_collection=utc_now_iso(), clear_error=not bool(out.get("errors")))
            if out.get("errors"):
                self.update_config(last_error=str(out["errors"][0]))
            return out
        except Exception as exc:
            self.update_config(last_error=f"{type(exc).__name__}: {exc}")
            return {"errors": [str(exc)]}
        finally:
            self._poll_lock.release()

    def _loop(self) -> None:
        while not self._stop_evt.is_set():
            if not self._pause_evt.is_set():
                self.manual_scan()
            iv = self.get_config()["interval_seconds"]
            self._stop_evt.wait(timeout=iv)

    def start(
        self,
        *,
        interval_seconds: Optional[int] = None,
        windows_channels: Optional[List[str]] = None,
        log_files: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        with self._state_lock:
            self.update_config(
                enabled=True,
                interval_seconds=interval_seconds,
                windows_channels=windows_channels,
                log_files=log_files,
            )
            self._pause_evt.clear()
            self._runtime_status = "running"
            if not (self._thread and self._thread.is_alive()):
                self._stop_evt.clear()
                self._thread = threading.Thread(target=self._loop, name="mon-scheduler", daemon=True)
                self._thread.start()
        return self.status()

    def pause(self) -> Dict[str, Any]:
        with self._state_lock:
            if self._runtime_status == "running":
                self._pause_evt.set()
                self._runtime_status = "paused"
        return self.status()

    def resume(self) -> Dict[str, Any]:
        with self._state_lock:
            if self._runtime_status == "paused":
                self._pause_evt.clear()
                self._runtime_status = "running"
        return self.status()

    def stop(self) -> Dict[str, Any]:
        with self._state_lock:
            self._stop_evt.set()
            self._pause_evt.clear()
            t = self._thread
            self.update_config(enabled=False)
            self._runtime_status = "stopped"
        if t and t.is_alive():
            t.join(timeout=2.5)
        self._thread = None
        return self.status()

    def status(self) -> Dict[str, Any]:
        cfg = self.get_config()
        return {
            "status": self._runtime_status,
            **cfg,
        }
