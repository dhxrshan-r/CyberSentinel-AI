"""Subphase 7.1: Repeatable baseline benchmark across startup, API, ML, RAG, Agents, DB & Monitoring."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import psutil

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _percentiles(samples_ms: List[float]) -> Dict[str, float]:
    if not samples_ms:
        return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0}
    ordered = sorted(samples_ms)
    n = len(ordered)
    def pct(p: float) -> float:
        idx = min(n - 1, max(0, int(round((p / 100.0) * (n - 1)))))
        return round(ordered[idx], 3)
    return {
        "count": n,
        "mean_ms": round(statistics.mean(ordered), 3),
        "p50_ms": pct(50),
        "p95_ms": pct(95),
        "p99_ms": pct(99),
        "min_ms": round(ordered[0], 3),
        "max_ms": round(ordered[-1], 3),
    }


def _measure_cold_startup() -> Dict[str, Any]:
    py = str(ROOT / ".venv" / "Scripts" / "python.exe")
    t0 = time.perf_counter()
    res = subprocess.run(
        [
            py,
            "-c",
            (
                "import time; t0=time.perf_counter(); "
                "import app; t_app=time.perf_counter()-t0; "
                "from ml.predict import load_model_bundle, get_active_dataset_key; "
                "t1=time.perf_counter(); ds=get_active_dataset_key(); load_model_bundle(ds); t_ml=time.perf_counter()-t1; "
                "from rag.vector_store import get_collection_stats; from rag.embeddings import get_embeddings; "
                "t2=time.perf_counter(); get_collection_stats(); get_embeddings(); t_kb=time.perf_counter()-t2; "
                "import json; print(json.dumps({'app_import_s': round(t_app,3), 'model_load_s': round(t_ml,3), 'kb_init_s': round(t_kb,3)}))"
            ),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=180,
    )
    total_wall = round(time.perf_counter() - t0, 3)
    parsed = {}
    if res.returncode == 0:
        for line in reversed(res.stdout.strip().splitlines()):
            if line.strip().startswith("{"):
                parsed = json.loads(line.strip())
                break
    return {"subprocess_wall_s": total_wall, "returncode": res.returncode, **parsed}


def _measure_ml_inference() -> Dict[str, Any]:
    from ml.predict import get_active_dataset_key, load_model_bundle, predict_network_traffic

    ds = get_active_dataset_key() or "cicids2018"
    bundle = load_model_bundle(ds)
    features = bundle["schema"].get("feature_cols") or bundle["schema"].get("features", [])
    sample_row = {f: 1.0 for f in features}
    batch_100 = [dict(sample_row) for _ in range(100)]

    # Single-record cold+warm
    single_times = []
    for _ in range(15):
        t0 = time.perf_counter()
        predict_network_traffic([sample_row], dataset_key=ds)
        single_times.append((time.perf_counter() - t0) * 1000.0)

    # Batch-100 throughput
    batch_times = []
    for _ in range(10):
        t0 = time.perf_counter()
        predict_network_traffic(batch_100, dataset_key=ds)
        batch_times.append((time.perf_counter() - t0) * 1000.0)

    mean_batch_ms = statistics.mean(batch_times)
    return {
        "dataset": ds,
        "feature_count": len(features),
        "single_record_ms": _percentiles(single_times),
        "batch_100_ms": _percentiles(batch_times),
        "batch_throughput_samples_per_sec": round((100.0 / (mean_batch_ms / 1000.0)), 2) if mean_batch_ms > 0 else 0.0,
    }


def _measure_rag() -> Dict[str, Any]:
    from rag.retriever import clear_retriever_cache, query_knowledge

    queries = [
        "CVE-2021-44228 Log4Shell mitigation",
        "MITRE ATT&CK T1110 brute force",
        "NIST cybersecurity incident response guidance",
        "SSH failed authentication sigma detection rule",
        "CISA KEV actively exploited vulnerability remediation",
    ]
    clear_retriever_cache()
    cold_times = []
    for q in queries:
        t0 = time.perf_counter()
        query_knowledge(q, top_k=5, mode="hybrid")
        cold_times.append((time.perf_counter() - t0) * 1000.0)

    warm_times = []
    for _ in range(3):
        for q in queries:
            t0 = time.perf_counter()
            query_knowledge(q, top_k=5, mode="hybrid")
            warm_times.append((time.perf_counter() - t0) * 1000.0)

    return {
        "cold_query_ms": _percentiles(cold_times),
        "warm_query_ms": _percentiles(warm_times),
    }


def _measure_sqlite(tmp_db: Path) -> Dict[str, Any]:
    shutil.copy2(ROOT / "sentinel.db", tmp_db)
    read_times = []
    write_times = []
    with sqlite3.connect(str(tmp_db), timeout=20) as conn:
        for _ in range(30):
            t0 = time.perf_counter()
            conn.execute("SELECT COUNT(*) FROM monitoring_events").fetchall()
            conn.execute("SELECT alert_id, severity, detection_timestamp FROM monitoring_alerts ORDER BY detection_timestamp DESC LIMIT 50").fetchall()
            read_times.append((time.perf_counter() - t0) * 1000.0)
        for i in range(20):
            t0 = time.perf_counter()
            conn.execute(
                "INSERT INTO audit (ts, incident, action) VALUES (?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), f"bench_{i}", "baseline_write"),
            )
            conn.commit()
            write_times.append((time.perf_counter() - t0) * 1000.0)
    return {"read_query_ms": _percentiles(read_times), "write_commit_ms": _percentiles(write_times)}


def _measure_api_and_monitoring(tmp_db: Path) -> Dict[str, Any]:
    os.environ["CYBER_DB"] = str(tmp_db)
    from fastapi.testclient import TestClient
    import app as cs_app
    from agents.auth import bootstrap_admin, authenticate_user
    from monitoring.monitoring_service import MonitoringService

    cs_app.DB = tmp_db
    cs_app.init()
    try:
        bootstrap_admin("bench_admin", "BenchPass!2026", db_path=tmp_db)
    except Exception:
        pass
    sess = authenticate_user("bench_admin", "BenchPass!2026", db_path=tmp_db)
    headers = {"Authorization": f"Bearer {sess['access_token']}"}

    # Monitoring 100-event batch baseline
    svc = MonitoringService(db_path=tmp_db)
    records = [
        {
            "ts": "2026-12-18T10:00:00Z",
            "ip": f"198.51.100.{(i % 20) + 1}",
            "account": "alice" if i % 2 == 0 else "admin",
            "event": "login_failed" if i % 5 == 0 else "login_success",
            "bytes": 128,
        }
        for i in range(100)
    ]
    t_mon0 = time.perf_counter()
    ing = svc.ingest_raw(records=records, source_type="api_submission", source_name="bench_100", is_demo=True)
    svc.queue.flush(timeout=20.0)
    mon_total_ms = round((time.perf_counter() - t_mon0) * 1000.0, 3)
    mon_stats = svc.queue.stats()
    svc.shutdown()

    endpoint_latencies: Dict[str, Any] = {}
    with TestClient(cs_app.app) as client:
        routes = [
            "/api/auth/status",
            "/api/dashboard/summary?range=24h",
            "/api/events?limit=50",
            "/api/models/status",
            "/api/knowledge/collections",
            "/api/reports/catalog",
        ]
        for ep in routes:
            # 1 warmup + 10 measured
            client.get(ep, headers=headers)
            times = []
            for _ in range(10):
                t0 = time.perf_counter()
                r = client.get(ep, headers=headers)
                assert r.status_code == 200, f"{ep} -> {r.status_code}"
                times.append((time.perf_counter() - t0) * 1000.0)
            endpoint_latencies[ep] = _percentiles(times)

    return {
        "api_endpoints_ms": endpoint_latencies,
        "monitoring_100_events": {
            "enqueued": ing.get("enqueued", ing.get("accepted", 0)),
            "duplicates": ing.get("duplicates_skipped", ing.get("duplicates", 0)),
            "total_drain_ms": mon_total_ms,
            "throughput_events_per_sec": round(100.0 / (mon_total_ms / 1000.0), 2) if mon_total_ms > 0 else 0.0,
            "mean_queue_item_latency_ms": mon_stats.get("mean_processing_latency_ms"),
        },
    }


def _measure_agents(tmp_db: Path) -> Dict[str, Any]:
    from agents.orchestrator import start_investigation_workflow

    events = [
        {"ts": "2026-12-18T10:01:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
        {"ts": "2026-12-18T10:02:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
        {"ts": "2026-12-18T10:03:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
        {"ts": "2026-12-18T10:04:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_success", "bytes": 0},
    ]

    # Deterministic fallback run (force unset key locally in env temporarily)
    saved_key = os.environ.pop("GEMINI_API_KEY", None)
    t0 = time.perf_counter()
    det_res = start_investigation_workflow(
        events=events,
        raw_log_lines=["Failed password for admin from 198.51.100.77 port 5001 ssh2"],
        objective="Baseline deterministic SSH brute-force investigation",
        enable_interrupt=False,
        db_path=tmp_db,
        is_demo=True,
    )
    det_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if saved_key is not None:
        os.environ["GEMINI_API_KEY"] = saved_key

    out: Dict[str, Any] = {
        "deterministic_fallback": {
            "execution_mode": det_res.get("execution_mode"),
            "duration_ms": det_ms,
            "execution_path": det_res.get("execution_path", []),
            "trace_steps": len(det_res.get("agent_execution_trace", [])),
        }
    }

    # Bounded single live Gemini benchmark if key exists
    if os.getenv("GEMINI_API_KEY", "").strip():
        t1 = time.perf_counter()
        llm_res = start_investigation_workflow(
            events=events,
            raw_log_lines=["Failed password for admin from 198.51.100.77 port 5001 ssh2"],
            objective="Baseline live Gemini SSH brute-force investigation",
            enable_interrupt=False,
            db_path=tmp_db,
            is_demo=True,
        )
        llm_ms = round((time.perf_counter() - t1) * 1000.0, 2)
        llm_trace = llm_res.get("agent_execution_trace", [])
        llm_calls = sum(1 for t in llm_trace if t.get("llm_mode") == "llm")
        out["live_gemini"] = {
            "execution_mode": llm_res.get("execution_mode"),
            "duration_ms": llm_ms,
            "execution_path": llm_res.get("execution_path", []),
            "trace_steps": len(llm_trace),
            "llm_call_count": llm_calls,
        }
    return out


def main() -> int:
    proc = psutil.Process()
    cpu_start = psutil.cpu_percent(interval=0.2)
    rss_start_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_p7_base_"))
    tmp_db = tmp_dir / "bench.db"
    try:
        cold = _measure_cold_startup()
        api_mon = _measure_api_and_monitoring(tmp_db)
        sqlite_res = _measure_sqlite(tmp_db)
        ml_res = _measure_ml_inference()
        rag_res = _measure_rag()
        agent_res = _measure_agents(tmp_db)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    rss_end_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    cpu_end = psutil.cpu_percent(interval=0.2)

    dist_js = list((ROOT / "frontend" / "dist" / "assets").glob("*.js"))
    bundle_bytes = sum(f.stat().st_size for f in dist_js)

    report = {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "cold_startup": cold,
        "ml_inference": ml_res,
        "rag_retrieval": rag_res,
        "sqlite": sqlite_res,
        "api_and_monitoring": api_mon,
        "agents": agent_res,
        "frontend_bundle": {
            "js_files": [{"file": f.name, "size_kb": round(f.stat().st_size / 1024, 2)} for f in dist_js],
            "total_js_kb": round(bundle_bytes / 1024, 2),
        },
        "process_resources": {
            "cpu_percent_before": cpu_start,
            "cpu_percent_after": cpu_end,
            "rss_mb_before": rss_start_mb,
            "rss_mb_after": rss_end_mb,
        },
    }

    out_dir = ROOT / "reports" / "phase7"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "performance_baseline.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_lines = [
        "# Phase 7 Performance Baseline Report",
        "",
        f"Measured at: `{report['measured_at']}`",
        "",
        "## Key Measured Baselines",
        f"- **Cold Import (`app` + ML + KB)**: `app={cold.get('app_import_s')}s`, `ml={cold.get('model_load_s')}s`, `kb={cold.get('kb_init_s')}s` (wall `{cold.get('subprocess_wall_s')}s`)",
        f"- **ML Single / Batch-100**: single mean `{ml_res['single_record_ms']['mean_ms']} ms`, batch-100 mean `{ml_res['batch_100_ms']['mean_ms']} ms` (`{ml_res['batch_throughput_samples_per_sec']}` samples/s)",
        f"- **Hybrid RAG Cold / Warm**: cold mean `{rag_res['cold_query_ms']['mean_ms']} ms` (P95 `{rag_res['cold_query_ms']['p95_ms']} ms`), warm mean `{rag_res['warm_query_ms']['mean_ms']} ms` (P95 `{rag_res['warm_query_ms']['p95_ms']} ms`)",
        f"- **SQLite Read / Write**: read P95 `{sqlite_res['read_query_ms']['p95_ms']} ms`, write P95 `{sqlite_res['write_commit_ms']['p95_ms']} ms`",
        f"- **Monitoring 100-Event Drain**: `{api_mon['monitoring_100_events']['total_drain_ms']} ms` (`{api_mon['monitoring_100_events']['throughput_events_per_sec']}` events/s)",
        f"- **Agent Deterministic Fallback**: `{agent_res['deterministic_fallback']['duration_ms']} ms`",
    ]
    if "live_gemini" in agent_res:
        md_lines.append(f"- **Agent Live Gemini ({agent_res['live_gemini']['execution_mode']})**: `{agent_res['live_gemini']['duration_ms']} ms` across `{agent_res['live_gemini']['trace_steps']}` trace steps")
    md_lines.extend([
        f"- **Frontend Total JS Bundle**: `{report['frontend_bundle']['total_js_kb']} KB`",
        f"- **Process RSS Memory**: `{rss_start_mb} MB` -> `{rss_end_mb} MB`",
        "",
        "## API Endpoint Latencies (10 warm requests after 1 warmup)",
        "| Endpoint | P50 (ms) | P95 (ms) | Mean (ms) |",
        "| --- | --- | --- | --- |",
    ])
    for ep, m in api_mon["api_endpoints_ms"].items():
        md_lines.append(f"| `{ep}` | {m['p50_ms']} | {m['p95_ms']} | {m['mean_ms']} |")

    (out_dir / "performance_baseline.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "cold_wall_s": cold.get("subprocess_wall_s"),
        "rag_cold_mean_ms": rag_res["cold_query_ms"]["mean_ms"],
        "rag_warm_mean_ms": rag_res["warm_query_ms"]["mean_ms"],
        "det_agent_ms": agent_res["deterministic_fallback"]["duration_ms"],
        "live_gemini_ms": agent_res.get("live_gemini", {}).get("duration_ms"),
        "frontend_js_kb": report["frontend_bundle"]["total_js_kb"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
