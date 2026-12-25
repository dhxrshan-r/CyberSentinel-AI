"""Subphase 7.6: Benchmark SQLite DELETE vs WAL + composite index query latency, plans, and concurrency."""

from __future__ import annotations

import json
import sqlite3
import statistics
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod
from database.maintenance import run_write_with_retry
from database.migrations.manager import apply_migrations
from monitoring.monitoring_service import MonitoringService

OUT_DIR = ROOT / "reports" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def _pct(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 3)


def _seed_benchmark_db(db_path: Path) -> None:
    orig_db = app_mod.DB
    app_mod.DB = db_path
    try:
        with closing(sqlite3.connect(db_path, timeout=20)) as conn:
            conn.executescript(
                "CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, ts TEXT, ip TEXT, account TEXT, event TEXT, bytes INTEGER);"
                "CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, payload TEXT, status TEXT);"
                "CREATE TABLE IF NOT EXISTS audit(ts TEXT, incident TEXT, action TEXT);"
            )
        app_mod.init_approvals_table(db_path)
        app_mod.init_memory_tables(db_path)
        svc = MonitoringService(db_path=db_path)
        svc.shutdown()
    finally:
        app_mod.DB = orig_db

    now_dt = datetime.now(timezone.utc)
    sevs = ["Critical", "High", "Medium", "Low"]
    statuses = ["processed", "queued", "failed"]
    acks = ["Open", "Under Review", "Resolved"]
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        # Reset to legacy DELETE journal_mode to simulate pre-7.6 baseline cleanly
        conn.execute("PRAGMA journal_mode = DELETE")
        ev_rows = []
        al_rows = []
        inv_rows = []
        for i in range(2500):
            ts = (now_dt - timedelta(minutes=i)).isoformat()
            sev = sevs[i % 4]
            ev_rows.append(
                (
                    f"ev-{i}",
                    f"hash-{i}",
                    "app_log" if i % 2 == 0 else "replay",
                    "auth.log",
                    str(i),
                    ts,
                    ts,
                    "authentication",
                    "login_failed",
                    sev,
                    "host-1",
                    "192.0.2.10",
                    "10.0.0.5",
                    "svc",
                    "Sample benchmark event",
                    "{}",
                    "",
                    statuses[i % 3],
                    "{}",
                    1,
                    0,
                    "",
                    "known_suspicious",
                    "{}",
                    1.2,
                    ts,
                    ts,
                )
            )
        for i in range(1000):
            ts = (now_dt - timedelta(minutes=i)).isoformat()
            al_rows.append(
                (
                    f"al-{i}",
                    f"inc-{i%200}",
                    f"fp-{i%250}",
                    "ml",
                    sevs[i % 4],
                    "summary",
                    ts,
                    "completed",
                    acks[i % 3],
                    None,
                    None,
                    None,
                    "Monitor",
                    1,
                    1,
                    ts,
                )
            )
        for i in range(300):
            ts = (now_dt - timedelta(minutes=i)).isoformat()
            inv_rows.append(
                (
                    f"inv-{i}",
                    f"inc-{i}",
                    "Benchmark investigation",
                    "auth_incident",
                    "completed" if i % 5 else "waiting_for_approval",
                    "deterministic_fallback",
                    "[]",
                    "[]",
                    "benchmark",
                    "[]",
                    "{}",
                    12.5,
                    None,
                    ts,
                    ts,
                )
            )
        with conn:
            conn.executemany(
                """
                INSERT INTO monitoring_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                ev_rows,
            )
            conn.executemany(
                """
                INSERT INTO monitoring_alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                al_rows,
            )
            conn.executemany(
                """
                INSERT INTO investigations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                inv_rows,
            )


BENCH_QUERIES = [
    (
        "alerts_by_severity_ts",
        "SELECT alert_id, detection_timestamp FROM monitoring_alerts WHERE severity='Critical' ORDER BY detection_timestamp DESC LIMIT 50",
    ),
    (
        "alerts_by_ack_ts",
        "SELECT alert_id, severity FROM monitoring_alerts WHERE acknowledgement_status='Open' ORDER BY detection_timestamp DESC LIMIT 50",
    ),
    (
        "events_by_severity_ts",
        "SELECT event_id, event_timestamp FROM monitoring_events WHERE severity='High' ORDER BY event_timestamp DESC LIMIT 100",
    ),
    (
        "events_by_source_ts",
        "SELECT event_id, source_name FROM monitoring_events WHERE source_type='replay' ORDER BY event_timestamp DESC LIMIT 100",
    ),
    (
        "investigations_by_status_upd",
        "SELECT investigation_id, updated_at FROM investigations WHERE status='waiting_for_approval' ORDER BY updated_at DESC LIMIT 20",
    ),
]


def _measure_queries(db_path: Path, iterations: int = 80) -> Dict[str, Any]:
    plans: Dict[str, str] = {}
    latencies: Dict[str, List[float]] = {name: [] for name, _ in BENCH_QUERIES}
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        for name, sql in BENCH_QUERIES:
            plan_rows = conn.execute(f"EXPLAIN QUERY PLAN {sql}").fetchall()
            plans[name] = " | ".join(str(r[-1]) for r in plan_rows)
        for _ in range(iterations):
            for name, sql in BENCH_QUERIES:
                t0 = time.perf_counter()
                conn.execute(sql).fetchall()
                latencies[name].append((time.perf_counter() - t0) * 1000.0)
    per_query = {}
    all_ms: List[float] = []
    for name, vals in latencies.items():
        all_ms.extend(vals)
        per_query[name] = {
            "mean_ms": round(statistics.mean(vals), 3),
            "p95_ms": _pct(vals, 95),
            "plan": plans[name],
            "uses_index": "USING INDEX" in plans[name].upper() or "COVERING INDEX" in plans[name].upper(),
        }
    return {
        "overall_mean_ms": round(statistics.mean(all_ms), 3),
        "overall_p95_ms": _pct(all_ms, 95),
        "per_query": per_query,
    }


def _measure_concurrent_writes(db_path: Path, workers: int = 6, writes_per_worker: int = 25) -> Dict[str, Any]:
    def _worker(wid: int) -> Dict[str, Any]:
        ms_list = []
        errors = 0
        for j in range(writes_per_worker):
            t0 = time.perf_counter()
            try:
                def _do_write(conn: sqlite3.Connection) -> None:
                    ts = datetime.now(timezone.utc).isoformat()
                    conn.execute(
                        "INSERT INTO events(id, ts, ip, account, event, bytes) VALUES (?, ?, ?, ?, ?, ?)",
                        (f"bench-{wid}-{j}-{uuid.uuid4().hex[:8]}", ts, "192.0.2.99", "bench_usr", "login_failed", 64),
                    )

                run_write_with_retry(db_path, _do_write, max_retries=5)
                ms_list.append((time.perf_counter() - t0) * 1000.0)
            except Exception:
                errors += 1
        return {"ms": ms_list, "errors": errors}

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        res = list(pool.map(_worker, range(workers)))
    total_s = time.perf_counter() - t0
    all_ms = [m for r in res for m in r["ms"]]
    total_errors = sum(r["errors"] for r in res)
    return {
        "total_writes": workers * writes_per_worker,
        "errors": total_errors,
        "wall_seconds": round(total_s, 3),
        "writes_per_sec": round(len(all_ms) / max(total_s, 1e-6), 2),
        "p50_ms": _pct(all_ms, 50),
        "p95_ms": _pct(all_ms, 95),
    }


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        bench_db = Path(td) / "bench_sqlite.db"
        _seed_benchmark_db(bench_db)

        baseline_reads = _measure_queries(bench_db)
        baseline_writes = _measure_concurrent_writes(bench_db)

        apply_migrations(bench_db)

        optimized_reads = _measure_queries(bench_db)
        optimized_writes = _measure_concurrent_writes(bench_db)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_scale": {"monitoring_events": 2500, "monitoring_alerts": 1000, "investigations": 300},
        "baseline_delete_no_composite_indexes": {
            "reads": baseline_reads,
            "concurrent_writes": baseline_writes,
        },
        "optimized_wal_with_composite_indexes": {
            "reads": optimized_reads,
            "concurrent_writes": optimized_writes,
        },
        "indexed_query_count": sum(1 for v in optimized_reads["per_query"].values() if v["uses_index"]),
        "total_benchmarked_queries": len(BENCH_QUERIES),
    }
    (OUT_DIR / "database_benchmark.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({
        "baseline_read_mean_ms": baseline_reads["overall_mean_ms"],
        "optimized_read_mean_ms": optimized_reads["overall_mean_ms"],
        "baseline_write_wps": baseline_writes["writes_per_sec"],
        "optimized_write_wps": optimized_writes["writes_per_sec"],
        "indexed_queries": f"{summary['indexed_query_count']}/{summary['total_benchmarked_queries']}",
    }, indent=2))


if __name__ == "__main__":
    main()
