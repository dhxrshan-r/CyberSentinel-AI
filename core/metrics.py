"""Thread-safe bounded runtime metrics collector across HTTP, caches, breakers, ML, RAG, DB, and resources."""

from __future__ import annotations

import os
import statistics
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil

from agents.execution_cache import LLM_CACHE
from agents.performance import get_recent_agent_performance
from agents.provider_resilience import PROVIDER_BREAKER
from database.maintenance import get_database_status
from rag.cache import RAG_CACHE
from security.rate_limiter import RATE_LIMITER


class SystemMetricsCollector:
    """Bounded in-memory telemetry tracker for API latency, errors, and subsystem caches."""

    def __init__(self, max_samples: int = 500) -> None:
        self._lock = threading.RLock()
        self._started_at = datetime.now(timezone.utc).isoformat()
        self._start_mono = time.monotonic()
        self._max_samples = max(50, int(max_samples))
        self._latencies_ms: "deque[float]" = deque(maxlen=self._max_samples)
        self._requests_total = 0
        self._errors_4xx = 0
        self._errors_5xx = 0
        self._endpoint_counts: Dict[str, int] = {}

    def record_http_request(self, path: str, method: str, status_code: int, duration_ms: float) -> None:
        with self._lock:
            self._requests_total += 1
            if 400 <= status_code < 500:
                self._errors_4xx += 1
            elif status_code >= 500:
                self._errors_5xx += 1
            self._latencies_ms.append(round(float(duration_ms), 2))
            key = f"{method} {path}"
            if len(self._endpoint_counts) < 200 or key in self._endpoint_counts:
                self._endpoint_counts[key] = self._endpoint_counts.get(key, 0) + 1

    def snapshot(self, db_path: Optional[Path] = None, monitoring_service: Any = None) -> Dict[str, Any]:
        with self._lock:
            lats = sorted(self._latencies_ms)
            p50 = lats[int(0.50 * (len(lats) - 1))] if lats else 0.0
            p95 = lats[int(0.95 * (len(lats) - 1))] if lats else 0.0
            mean_ms = round(statistics.mean(lats), 2) if lats else 0.0
            top_eps = sorted(self._endpoint_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
            http_block = {
                "requests_total": self._requests_total,
                "errors_4xx": self._errors_4xx,
                "errors_5xx": self._errors_5xx,
                "sample_window": len(lats),
                "mean_ms": mean_ms,
                "p50_ms": p50,
                "p95_ms": p95,
                "top_endpoints": [{"endpoint": k, "count": v} for k, v in top_eps],
            }

        proc = psutil.Process(os.getpid())
        db_stat = get_database_status(db_path) if db_path else {}
        mon_stat = monitoring_service.queue.stats() if monitoring_service is not None else {}
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "uptime_seconds": round(time.monotonic() - self._start_mono, 2),
            "started_at": self._started_at,
            "http": http_block,
            "caches": {
                "llm_execution_cache": LLM_CACHE.stats(),
                "rag_multi_level_cache": RAG_CACHE.stats(),
            },
            "provider_circuit_breaker": PROVIDER_BREAKER.status(),
            "agent_performance": get_recent_agent_performance(limit=15),
            "rate_limiter": RATE_LIMITER.stats(),
            "monitoring_queue": mon_stat,
            "database_summary": {
                "journal_mode": db_stat.get("pragmas", {}).get("journal_mode"),
                "size_mb": db_stat.get("size_mb"),
                "index_count": db_stat.get("index_count"),
            },
            "process": {
                "rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
                "threads": proc.num_threads(),
                "cpu_pct": proc.cpu_percent(interval=None),
            },
        }


SYSTEM_METRICS = SystemMetricsCollector()
