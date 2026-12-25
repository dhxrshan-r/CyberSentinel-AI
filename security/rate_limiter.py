"""Bounded thread-safe sliding-window rate limiter with LRU key eviction."""

from __future__ import annotations

import os
import threading
import time
from collections import OrderedDict, deque
from typing import Dict, Tuple


class SlidingWindowRateLimiter:
    """In-memory per-(bucket, key) sliding-window rate limiter with bounded memory."""

    def __init__(self, max_keys: int = 10_000) -> None:
        self._lock = threading.RLock()
        self._max_keys = max(100, int(max_keys))
        self._windows: "OrderedDict[str, deque[float]]" = OrderedDict()

    def check(self, key: str, limit: int, window_seconds: int) -> Tuple[bool, int, int]:
        """Record an attempt if permitted. Returns (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - max(1, int(window_seconds))
        cap = max(1, int(limit))
        with self._lock:
            dq = self._windows.get(key)
            if dq is None:
                while len(self._windows) >= self._max_keys:
                    self._windows.popitem(last=False)
                dq = deque()
                self._windows[key] = dq
            else:
                self._windows.move_to_end(key)

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= cap:
                retry_after = max(1, int((dq[0] + window_seconds) - now) + 1)
                return False, 0, retry_after

            dq.append(now)
            remaining = max(0, cap - len(dq))
            return True, remaining, 0

    def reset(self, prefix: Optional[str] = None) -> None:
        with self._lock:
            if not prefix:
                self._windows.clear()
            else:
                for k in [k for k in self._windows if k.startswith(prefix)]:
                    self._windows.pop(k, None)

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {"tracked_keys": len(self._windows), "max_keys": self._max_keys}


from typing import Optional  # noqa: E402

DEFAULT_RATE_LIMITS: Dict[str, Tuple[int, int]] = {
    "auth_login": (int(os.getenv("RL_AUTH_LOGIN_LIMIT", "15")), int(os.getenv("RL_AUTH_LOGIN_WINDOW", "60"))),
    "auth_bootstrap": (int(os.getenv("RL_AUTH_BOOTSTRAP_LIMIT", "10")), int(os.getenv("RL_AUTH_BOOTSTRAP_WINDOW", "300"))),
    "investigations_start": (int(os.getenv("RL_INV_START_LIMIT", "25")), int(os.getenv("RL_INV_START_WINDOW", "60"))),
    "knowledge_search": (int(os.getenv("RL_KB_SEARCH_LIMIT", "90")), int(os.getenv("RL_KB_SEARCH_WINDOW", "60"))),
    "knowledge_sync": (int(os.getenv("RL_KB_SYNC_LIMIT", "10")), int(os.getenv("RL_KB_SYNC_WINDOW", "300"))),
    "models_predict": (int(os.getenv("RL_MODEL_PREDICT_LIMIT", "90")), int(os.getenv("RL_MODEL_PREDICT_WINDOW", "60"))),
    "models_train": (int(os.getenv("RL_MODEL_TRAIN_LIMIT", "5")), int(os.getenv("RL_MODEL_TRAIN_WINDOW", "300"))),
    "upload_ingest": (int(os.getenv("RL_UPLOAD_LIMIT", "30")), int(os.getenv("RL_UPLOAD_WINDOW", "60"))),
    "reports_export": (int(os.getenv("RL_REPORTS_LIMIT", "40")), int(os.getenv("RL_REPORTS_WINDOW", "60"))),
}

RATE_LIMITER = SlidingWindowRateLimiter()
