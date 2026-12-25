"""Subphase 7.3: Investigation-scoped LLM & agent execution telemetry tracker."""

from __future__ import annotations

import contextvars
import threading
from collections import deque
from typing import Any, Deque, Dict, List, Optional

_CURRENT_SCOPE: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar("cs_agent_perf_scope", default=None)
_HISTORY_LOCK = threading.RLock()
_RECENT_INVESTIGATIONS: Deque[Dict[str, Any]] = deque(maxlen=50)


def start_metrics_scope(investigation_id: str) -> contextvars.Token:
    scope = {
        "investigation_id": investigation_id,
        "llm_call_count": 0,
        "llm_cache_hits": 0,
        "llm_cache_misses": 0,
        "llm_latency_ms": 0.0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "fallback_count": 0,
        "retry_count": 0,
        "nodes": {},
    }
    return _CURRENT_SCOPE.set(scope)


def record_llm_event(
    *,
    cache_hit: bool = False,
    used_llm: bool = False,
    fallback: bool = False,
    latency_ms: float = 0.0,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    retries: int = 0,
) -> None:
    scope = _CURRENT_SCOPE.get()
    if scope is None:
        return
    if cache_hit:
        scope["llm_cache_hits"] += 1
    else:
        scope["llm_cache_misses"] += 1
    if used_llm:
        scope["llm_call_count"] += 1
    if fallback:
        scope["fallback_count"] += 1
    scope["llm_latency_ms"] = round(scope["llm_latency_ms"] + latency_ms, 2)
    scope["prompt_tokens"] += int(prompt_tokens or 0)
    scope["completion_tokens"] += int(completion_tokens or 0)
    scope["retry_count"] += int(retries or 0)


def finish_metrics_scope(token: contextvars.Token, total_duration_ms: float, execution_mode: str) -> Dict[str, Any]:
    scope = _CURRENT_SCOPE.get() or {}
    _CURRENT_SCOPE.reset(token)
    summary = {
        "investigation_id": scope.get("investigation_id", ""),
        "execution_mode": execution_mode,
        "total_duration_ms": round(total_duration_ms, 2),
        "llm_call_count": scope.get("llm_call_count", 0),
        "llm_cache_hits": scope.get("llm_cache_hits", 0),
        "llm_cache_misses": scope.get("llm_cache_misses", 0),
        "llm_latency_ms": scope.get("llm_latency_ms", 0.0),
        "prompt_tokens": scope.get("prompt_tokens", 0),
        "completion_tokens": scope.get("completion_tokens", 0),
        "fallback_count": scope.get("fallback_count", 0),
        "retry_count": scope.get("retry_count", 0),
    }
    with _HISTORY_LOCK:
        _RECENT_INVESTIGATIONS.appendleft(summary)
    return summary


def get_recent_agent_performance(limit: int = 20) -> List[Dict[str, Any]]:
    with _HISTORY_LOCK:
        return list(_RECENT_INVESTIGATIONS)[:limit]
