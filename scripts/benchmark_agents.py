"""Subphase 7.3: Benchmark LangGraph agents across deterministic fallback, live uncached Gemini, and cached Gemini."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.execution_cache import LLM_CACHE
from agents.orchestrator import start_investigation_workflow
from agents.provider_resilience import PROVIDER_BREAKER, clear_client_pool


def _sample_payload() -> Dict[str, Any]:
    return {
        "events": [
            {"ts": "2026-12-18T10:01:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
            {"ts": "2026-12-18T10:02:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
            {"ts": "2026-12-18T10:03:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
            {"ts": "2026-12-18T10:04:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_success", "bytes": 0},
        ],
        "raw_log_lines": [
            "Failed password for invalid user admin from 198.51.100.77 port 5001 ssh2",
            "Accepted password for admin from 198.51.100.77 port 5004 ssh2",
        ],
        "objective": "Investigate repeated SSH failed logins followed by success from 198.51.100.77",
    }


def _summarize_run(res: Dict[str, Any], wall_ms: float) -> Dict[str, Any]:
    perf = res.get("performance_metrics", {})
    trace = res.get("agent_execution_trace", [])
    per_agent = [
        {"agent": t.get("agent_name"), "duration_ms": t.get("duration_ms"), "mode": t.get("llm_execution_mode")}
        for t in trace
    ]
    return {
        "investigation_id": res.get("investigation_id"),
        "execution_mode": res.get("execution_mode"),
        "wall_duration_ms": round(wall_ms, 2),
        "execution_path": res.get("execution_path", []),
        "llm_call_count": perf.get("llm_call_count", 0),
        "llm_cache_hits": perf.get("llm_cache_hits", 0),
        "llm_cache_misses": perf.get("llm_cache_misses", 0),
        "llm_latency_ms": perf.get("llm_latency_ms", 0.0),
        "prompt_tokens": perf.get("prompt_tokens", 0),
        "completion_tokens": perf.get("completion_tokens", 0),
        "fallback_count": perf.get("fallback_count", 0),
        "retry_count": perf.get("retry_count", 0),
        "per_agent_durations": per_agent,
    }


def main() -> int:
    # Pre-warm embeddings and ChromaDB so agent timings reflect workflow execution cleanly
    from rag.embeddings import get_embeddings
    from rag.vector_store import get_collection_stats

    get_embeddings()
    get_collection_stats()

    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_p7_agents_"))
    tmp_db = tmp_dir / "agent_bench.db"
    payload = _sample_payload()

    try:
        # 1. Deterministic fallback benchmark (explicitly blank GEMINI_API_KEY)
        saved_key = os.environ.get("GEMINI_API_KEY", "")
        os.environ["GEMINI_API_KEY"] = ""
        clear_client_pool()
        LLM_CACHE.clear()
        PROVIDER_BREAKER.reset()

        t0 = time.perf_counter()
        det_res = start_investigation_workflow(
            events=payload["events"],
            raw_log_lines=payload["raw_log_lines"],
            objective=payload["objective"],
            enable_interrupt=False,
            is_demo=True,
            db_path=tmp_db,
        )
        det_summary = _summarize_run(det_res, (time.perf_counter() - t0) * 1000.0)

        # Restore key for live Gemini benchmarks
        os.environ["GEMINI_API_KEY"] = saved_key
        live_uncached = None
        live_cached = None

        if saved_key.strip():
            LLM_CACHE.clear()
            PROVIDER_BREAKER.reset()
            t1 = time.perf_counter()
            u_res = start_investigation_workflow(
                events=payload["events"],
                raw_log_lines=payload["raw_log_lines"],
                objective=payload["objective"],
                enable_interrupt=False,
                is_demo=True,
                db_path=tmp_db,
            )
            live_uncached = _summarize_run(u_res, (time.perf_counter() - t1) * 1000.0)

            # Warm cached repeat (same evidence fingerprint, reusing grounded LLM cache)
            t2 = time.perf_counter()
            c_res = start_investigation_workflow(
                events=payload["events"],
                raw_log_lines=payload["raw_log_lines"],
                objective=payload["objective"],
                enable_interrupt=False,
                is_demo=True,
                db_path=tmp_db,
            )
            live_cached = _summarize_run(c_res, (time.perf_counter() - t2) * 1000.0)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # Compare against Subphase 7.1 baseline
    base_p = ROOT / "reports" / "phase7" / "performance_baseline.json"
    base_data = json.loads(base_p.read_text(encoding="utf-8")) if base_p.exists() else {}
    base_gemini_ms = (base_data.get("agents", {}).get("live_gemini", {}) or {}).get("duration_ms") or (base_data.get("agents", {}).get("deterministic_fallback", {}) or {}).get("duration_ms")

    report = {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "deterministic_fallback": det_summary,
        "live_gemini_uncached": live_uncached,
        "live_gemini_cached": live_cached,
        "cache_stats": LLM_CACHE.stats(),
        "circuit_breaker": PROVIDER_BREAKER.status(),
    }
    cmp_report = {
        "measured_at": report["measured_at"],
        "baseline_gemini_ms": base_gemini_ms,
        "optimized_uncached_gemini_ms": live_uncached["wall_duration_ms"] if live_uncached else None,
        "optimized_cached_gemini_ms": live_cached["wall_duration_ms"] if live_cached else None,
        "deterministic_fallback_ms": det_summary["wall_duration_ms"],
        "conditions": "Single comparable SSH brute-force investigation with ChromaDB & models already loaded; uncached vs LLM_CACHE warm reported separately.",
    }

    out_dir = ROOT / "reports" / "phase7"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "agent_performance.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out_dir / "llm_latency_comparison.json").write_text(json.dumps(cmp_report, indent=2), encoding="utf-8")

    md = [
        "# Phase 7 Agentic AI & Gemini Optimization Report",
        "",
        f"Measured at: `{report['measured_at']}`",
        "",
        "## Execution Modes Comparison",
        "| Mode | Execution Mode | Total Duration (ms) | LLM Calls | Cache Hits | LLM Latency (ms) | Tokens (In/Out) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
        f"| Deterministic Fallback | `{det_summary['execution_mode']}` | {det_summary['wall_duration_ms']} | {det_summary['llm_call_count']} | {det_summary['llm_cache_hits']} | {det_summary['llm_latency_ms']} | 0 / 0 |",
    ]
    if live_uncached:
        md.append(
            f"| Live Gemini (Uncached Cold) | `{live_uncached['execution_mode']}` | {live_uncached['wall_duration_ms']} | "
            f"{live_uncached['llm_call_count']} | {live_uncached['llm_cache_hits']} | {live_uncached['llm_latency_ms']} | "
            f"{live_uncached['prompt_tokens']} / {live_uncached['completion_tokens']} |"
        )
    if live_cached:
        md.append(
            f"| Live Gemini (Cached Warm) | `{live_cached['execution_mode']}` | {live_cached['wall_duration_ms']} | "
            f"{live_cached['llm_call_count']} | {live_cached['llm_cache_hits']} | {live_cached['llm_latency_ms']} | "
            f"{live_cached['prompt_tokens']} / {live_cached['completion_tokens']} |"
        )
    md.extend([
        "",
        "## Applied Optimizations",
        "- Cached YAML LLM config lookup and pooled persistent `ChatGoogleGenerativeAI` clients (`agents/provider_resilience.py`).",
        "- Added thread-safe `ProviderCircuitBreaker` + jittered backoff retry (`agents/provider_resilience.py`).",
        "- Added `LLMExecutionCache` LRU+TTL cache (`agents/execution_cache.py`), never caching approval decisions or fallbacks.",
        "- Parallelized read-only MITRE ATT&CK / NVD CVE / CISA KEV lookups in `agents/investigation_agent.py`.",
        "- Added per-investigation telemetry metrics (`agents/performance.py`).",
    ])
    (out_dir / "agent_optimization.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    print(json.dumps(cmp_report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
