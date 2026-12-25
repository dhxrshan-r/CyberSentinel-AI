"""Subphase 7.8: Stress-test MonitoringService ingestion, bounded queue throughput, correlation, and backpressure."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["GEMINI_API_KEY"] = ""
os.environ.setdefault("MONITOR_WORKERS", "4")

from database.migrations.manager import apply_migrations
from monitoring.event_queue import BackpressureError
from monitoring.event_schema import SecurityEvent
from monitoring.monitoring_service import MonitoringService

OUT_DIR = ROOT / "reports" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def _make_events(batch_tag: str, count: int) -> List[SecurityEvent]:
    events: List[SecurityEvent] = []
    now_iso = datetime.now(timezone.utc).isoformat()
    for i in range(count):
        is_susp = (i == 0 or i == count // 2)
        events.append(
            SecurityEvent(
                source_type="dataset_replay",
                source_name=f"stress_{batch_tag}",
                source_record_id=f"{batch_tag}-{i}",
                event_timestamp=now_iso,
                event_category="authentication" if is_susp else "application",
                event_type="login_failed" if is_susp else "service_heartbeat",
                severity="High" if is_susp else "Low",
                host_identifier="stress-host-01",
                source_ip="192.0.2.99" if is_susp else f"192.0.2.{(i % 10) + 1}",
                username=f"usr_{i % 10}",
                event_message=f"Failed password for admin stress_{batch_tag}_{i}" if is_susp else f"Health check ok {batch_tag}_{i}",
                is_demo=True,
                data_provenance={"mode": "REPLAY", "batch": batch_tag, "seq": i},
            )
        )
    return events


def main() -> None:
    os.environ["INVESTIGATION_COOLDOWN_SECONDS"] = "999999"
    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)
    stages: List[Dict[str, Any]] = []

    for total_events in (100, 1000, 5000):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / f"stress_{total_events}.db"
            svc = MonitoringService(db_path=db_path)
            apply_migrations(db_path)
            try:
                events = _make_events(f"b{total_events}", total_events)
                chunk_size = 250
                t0 = time.perf_counter()
                enqueued = 0
                duplicates = 0
                backpressure = 0

                for start in range(0, total_events, chunk_size):
                    chunk = events[start : start + chunk_size]
                    # Wait for queue headroom if full so no committed chunk collides with BackpressureError rollback
                    while svc.queue._q.qsize() + len(chunk) > svc.queue.max_queue_size:
                        backpressure += 1
                        time.sleep(0.05)
                    res = svc.queue.enqueue(chunk)
                    enqueued += int(res.get("enqueued", 0))
                    duplicates += int(res.get("duplicates", 0))

                svc.queue.flush(timeout=240.0)
                wall_s = time.perf_counter() - t0
                q_stats = svc.queue.stats()
                db_counts = q_stats.get("db_status_counts", {})
                succeeded = int(db_counts.get("succeeded", 0))
                dead_letter = int(db_counts.get("dead_letter", 0))

                stage_row = {
                    "target_events": total_events,
                    "enqueued": enqueued,
                    "duplicates_skipped": duplicates,
                    "backpressure_retries": backpressure,
                    "succeeded_db_count": succeeded,
                    "dead_letter_count": dead_letter,
                    "silent_drops": max(0, total_events - (succeeded + dead_letter)),
                    "wall_seconds": round(wall_s, 3),
                    "throughput_events_per_sec": round(succeeded / max(wall_s, 1e-6), 2),
                    "queue_mean_latency_ms": q_stats.get("mean_processing_latency_ms", 0.0),
                    "rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
                }
                stages.append(stage_row)
                print(f"[stage {total_events}]", json.dumps(stage_row), flush=True)
            finally:
                svc.shutdown()

    # Dedicated instant-overflow backpressure accounting check (small max_queue_size=50, burst=120)
    with tempfile.TemporaryDirectory() as td:
        from monitoring.event_queue import EventQueueManager

        db_bp = Path(td) / "bp.db"
        mgr = EventQueueManager(processor_fn=lambda ev: (time.sleep(0.02), {"overall_outcome": "known_benign"})[1], db_path=db_bp, max_queue_size=50, num_workers=1)
        bp_events = _make_events("bp", 120)
        rejected = False
        try:
            mgr.enqueue(bp_events)
        except BackpressureError:
            rejected = True
        mgr.flush(timeout=15.0)
        mgr.shutdown()

    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "batch_throughput_stages": stages,
        "backpressure_overflow_guard_triggered": rejected,
    }
    (OUT_DIR / "monitoring_throughput.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
