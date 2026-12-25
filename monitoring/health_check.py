"""Task 2 & 19: Resource monitoring, collector health aggregation, event retention, and log rotation."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import psutil

ROOT = Path(__file__).resolve().parent.parent


def get_resource_usage(db_path: Path) -> Dict[str, Any]:
    proc = psutil.Process(os.getpid())
    mem_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    disk = psutil.disk_usage(str(ROOT))
    db_size_mb = round(db_path.stat().st_size / (1024 * 1024), 3) if db_path.exists() else 0.0
    return {
        "cpu_percent": psutil.cpu_percent(interval=0.05),
        "process_memory_mb": mem_mb,
        "system_memory_percent": psutil.virtual_memory().percent,
        "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        "db_size_mb": db_size_mb,
    }


def prune_expired_events(db_path: Path, retention_days: int = 30) -> int:
    """Enforce configurable retention by removing succeeded old monitoring events."""
    if not db_path.exists():
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))).isoformat()
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        with conn:
            cur = conn.execute(
                "DELETE FROM monitoring_events WHERE created_at < ? AND processing_status IN ('succeeded', 'dead_letter')",
                (cutoff,),
            )
            return cur.rowcount


def rotate_oversized_logs(max_bytes: int = 5 * 1024 * 1024) -> int:
    """Rotate workspace logs under logs/ exceeding max_bytes."""
    logs_dir = ROOT / "logs"
    if not logs_dir.exists():
        return 0
    rotated = 0
    for p in logs_dir.glob("*.log"):
        if p.is_file() and p.stat().st_size > max_bytes:
            ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            p.rename(logs_dir / f"{p.stem}_{ts}.log.bak")
            p.write_text("", encoding="utf-8")
            rotated += 1
    return rotated


def build_monitoring_health(
    db_path: Path,
    scheduler_status: Dict[str, Any],
    queue_stats: Dict[str, Any],
    collector_details: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "status": "healthy" if not scheduler_status.get("last_error") else "degraded",
        "scheduler": scheduler_status,
        "queue": queue_stats,
        "collectors": collector_details,
        "resources": get_resource_usage(db_path),
    }
