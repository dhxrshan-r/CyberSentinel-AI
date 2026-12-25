"""Subphase 7.3: Bounded thread-safe LRU/TTL cache for reusable grounded LLM reasoning."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple


def _is_cache_enabled() -> bool:
    return os.getenv("LLM_CACHE_ENABLED", "true").strip().lower() in {"1", "true", "yes", "on"}


def _ttl_seconds() -> int:
    try:
        return max(10, int(os.getenv("LLM_CACHE_TTL_SECONDS", "600")))
    except ValueError:
        return 600


class LLMExecutionCache:
    """Thread-safe bounded LRU+TTL cache keyed by provider, model, prompt/kb/policy versions, and auth scope."""

    def __init__(self, max_entries: int = 256) -> None:
        self.max_entries = max_entries
        self._lock = threading.RLock()
        self._store: OrderedDict[str, Tuple[float, Dict[str, Any]]] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    @staticmethod
    def build_key(
        provider: str,
        model_version: str,
        prompt_version: str,
        system_role: str,
        structured_facts: str,
        schema_name: str = "",
        kb_version: str = "v1",
        policy_version: str = "v1",
        auth_scope: str = "system",
    ) -> str:
        facts_hash = hashlib.sha256((structured_facts or "").encode("utf-8")).hexdigest()
        raw = "|".join([
            provider.lower(),
            model_version,
            prompt_version,
            system_role,
            schema_name,
            kb_version,
            policy_version,
            auth_scope,
            facts_hash,
        ])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        if not _is_cache_enabled():
            return None
        now = time.time()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None
            exp, payload = entry
            if now >= exp:
                del self._store[key]
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
            return dict(payload)

    def put(self, key: str, value: Dict[str, Any], system_role: str = "") -> bool:
        if not _is_cache_enabled():
            return False
        # Never cache approval decisions or fallback/incomplete results
        if "approval" in (system_role or "").lower():
            return False
        if value.get("mode") != "llm" or not str(value.get("summary", "")).strip():
            return False
        ttl = _ttl_seconds()
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (time.time() + ttl, dict(value))
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)
                self._evictions += 1
        return True

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            total = self._hits + self._misses
            return {
                "enabled": _is_cache_enabled(),
                "entries": len(self._store),
                "max_entries": self.max_entries,
                "ttl_seconds": _ttl_seconds(),
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "hit_rate": round(self._hits / total, 4) if total > 0 else 0.0,
            }


LLM_CACHE = LLMExecutionCache(max_entries=256)
