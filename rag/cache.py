"""Subphase 7.4: Bounded multi-level LRU/TTL caches for query embeddings, exact IDs, and hybrid RAG results."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple


def _cache_enabled() -> bool:
    return os.getenv("RAG_CACHE_ENABLED", "true").strip().lower() in {"1", "true", "yes", "on"}


def _max_entries() -> int:
    try:
        return max(50, int(os.getenv("RAG_CACHE_MAX_ENTRIES", "1000")))
    except ValueError:
        return 1000


def _ttl_seconds() -> int:
    try:
        return max(10, int(os.getenv("RAG_CACHE_TTL_SECONDS", "900")))
    except ValueError:
        return 900


class _BoundedTTLCache:
    def __init__(self, name: str) -> None:
        self.name = name
        self._lock = threading.RLock()
        self._data: OrderedDict[str, Tuple[float, Any]] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, key: str) -> Optional[Any]:
        if not _cache_enabled():
            return None
        now = time.time()
        with self._lock:
            item = self._data.get(key)
            if item is None:
                self.misses += 1
                return None
            exp, val = item
            if now >= exp:
                del self._data[key]
                self.misses += 1
                return None
            self._data.move_to_end(key)
            self.hits += 1
            return val

    def put(self, key: str, val: Any) -> None:
        if not _cache_enabled():
            return
        max_n = _max_entries()
        exp = time.time() + _ttl_seconds()
        with self._lock:
            if key in self._data:
                self._data.move_to_end(key)
            self._data[key] = (exp, val)
            while len(self._data) > max_n:
                self._data.popitem(last=False)
                self.evictions += 1

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def approx_bytes(self) -> int:
        with self._lock:
            sample = list(self._data.values())[:50]
            if not sample:
                return 0
            avg = sum(sys.getsizeof(v) for _, v in sample) / len(sample)
            return int(avg * len(self._data))

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            total = self.hits + self.misses
            return {
                "entries": len(self._data),
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
                "hit_rate": round(self.hits / total, 4) if total > 0 else 0.0,
                "approx_kb": round(self.approx_bytes() / 1024.0, 2),
            }


class MultiLevelRAGCache:
    """Manages query embeddings, normalized query text, exact ID results, and hybrid RAG results with version invalidation."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._kb_version = 1
        self.embed_cache = _BoundedTTLCache("query_embeddings")
        self.exact_cache = _BoundedTTLCache("exact_identifiers")
        self.result_cache = _BoundedTTLCache("hybrid_results")

    @property
    def kb_version(self) -> int:
        with self._lock:
            return self._kb_version

    def invalidate_all(self, reason: str = "reindex") -> int:
        with self._lock:
            self._kb_version += 1
            ver = self._kb_version
        self.exact_cache.clear()
        self.result_cache.clear()
        # Keep embedding vectors only if model didn't change; clear if explicit invalidation
        if reason in {"embedding_change", "full_clear"}:
            self.embed_cache.clear()
        return ver

    @staticmethod
    def normalize_query(query: str) -> str:
        return " ".join((query or "").strip().lower().split())

    def embedding_key(self, norm_query: str, embedding_model: str) -> str:
        return hashlib.sha256(f"{embedding_model}|{norm_query}".encode("utf-8")).hexdigest()

    def result_key(
        self,
        norm_query: str,
        collections: List[str],
        top_k: int,
        threshold: float,
        mode: str,
        metadata_filter: Optional[Dict[str, Any]],
        persist_dir_str: str,
        embedding_model: str,
        auth_scope: str = "public",
    ) -> str:
        payload = json.dumps(
            {
                "v": self.kb_version,
                "q": norm_query,
                "c": sorted(collections),
                "k": top_k,
                "t": round(float(threshold), 4),
                "m": mode,
                "f": metadata_filter or {},
                "p": persist_dir_str,
                "e": embedding_model,
                "a": auth_scope,
            },
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def exact_key(self, id_token: str, collections: List[str], persist_dir_str: str) -> str:
        return hashlib.sha256(f"{self.kb_version}|{persist_dir_str}|{','.join(sorted(collections))}|{id_token.upper()}".encode("utf-8")).hexdigest()

    def stats(self) -> Dict[str, Any]:
        e = self.embed_cache.stats()
        x = self.exact_cache.stats()
        r = self.result_cache.stats()
        total_hits = e["hits"] + x["hits"] + r["hits"]
        total_misses = e["misses"] + x["misses"] + r["misses"]
        return {
            "enabled": _cache_enabled(),
            "kb_version": self.kb_version,
            "max_entries": _max_entries(),
            "ttl_seconds": _ttl_seconds(),
            "levels": {
                "query_embeddings": e,
                "exact_identifiers": x,
                "hybrid_results": r,
            },
            "overall_hit_rate": round(total_hits / (total_hits + total_misses), 4) if (total_hits + total_misses) > 0 else 0.0,
            "total_approx_kb": round(e["approx_kb"] + x["approx_kb"] + r["approx_kb"], 2),
        }


RAG_CACHE = MultiLevelRAGCache()
