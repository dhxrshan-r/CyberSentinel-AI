"""Subphase 7.3 / 7.9: LLM provider connection reuse, thread-safe circuit breaker & jittered retry resilience."""

from __future__ import annotations

import random
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple


class ProviderCircuitBreaker:
    """Thread-safe circuit breaker guarding against sustained provider outages/rate limits."""

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout_sec: float = 45.0,
        clock_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout_sec = max(0.0, float(recovery_timeout_sec))
        self._clock = clock_fn or time.monotonic
        self._lock = threading.RLock()
        self._state = "CLOSED"
        self._failures = 0
        self._opened_at = 0.0
        self._probe_in_flight = False
        self._last_error: Optional[str] = None

    def allow_request(self) -> bool:
        with self._lock:
            if self._state == "CLOSED":
                return True
            if self._state == "OPEN":
                if (self._clock() - self._opened_at) >= self.recovery_timeout_sec:
                    self._state = "HALF_OPEN"
                    self._probe_in_flight = True
                    return True
                return False
            # HALF_OPEN: allow only a single in-flight recovery probe at a time
            if not self._probe_in_flight:
                self._probe_in_flight = True
                return True
            return False

    def record_success(self) -> None:
        with self._lock:
            self._state = "CLOSED"
            self._failures = 0
            self._opened_at = 0.0
            self._probe_in_flight = False
            self._last_error = None

    def record_failure(self, err: str) -> None:
        with self._lock:
            self._failures += 1
            self._last_error = str(err)[:180]
            self._probe_in_flight = False
            if self._state == "HALF_OPEN" or self._failures >= self.failure_threshold:
                self._state = "OPEN"
                self._opened_at = self._clock()

    def reset(self) -> None:
        with self._lock:
            self._state = "CLOSED"
            self._failures = 0
            self._opened_at = 0.0
            self._probe_in_flight = False
            self._last_error = None

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "state": self._state,
                "consecutive_failures": self._failures,
                "failure_threshold": self.failure_threshold,
                "recovery_timeout_sec": self.recovery_timeout_sec,
                "probe_in_flight": self._probe_in_flight,
                "last_error": self._last_error,
            }


_CLIENT_LOCK = threading.RLock()
_CLIENT_POOL: Dict[Tuple[str, str, float, int, str], Any] = {}
PROVIDER_BREAKER = ProviderCircuitBreaker(failure_threshold=3, recovery_timeout_sec=45.0)


def get_pooled_chat_client(
    provider: str,
    model: str,
    temperature: float,
    timeout_sec: int,
    gemini_key: str = "",
    ollama_url: str = "",
) -> Any:
    """Reuse thread-safe provider client instances instead of rebuilding SDK clients per call."""
    key = (provider, model, round(float(temperature), 2), int(timeout_sec), ollama_url if provider == "ollama" else "gemini")
    with _CLIENT_LOCK:
        if key in _CLIENT_POOL:
            return _CLIENT_POOL[key]
        if provider == "gemini":
            from langchain_google_genai import ChatGoogleGenerativeAI

            client = ChatGoogleGenerativeAI(
                model=model,
                google_api_key=gemini_key,
                temperature=temperature,
                timeout=timeout_sec,
                max_retries=0,
            )
        elif provider == "ollama":
            from langchain_ollama import ChatOllama

            client = ChatOllama(model=model, base_url=ollama_url, temperature=temperature)
        else:
            return None
        _CLIENT_POOL[key] = client
        return client


def clear_client_pool() -> None:
    with _CLIENT_LOCK:
        _CLIENT_POOL.clear()


def compute_backoff_seconds(attempt: int, base: float = 0.4, cap: float = 6.0) -> float:
    exp = min(cap, base * (2 ** max(0, attempt - 1)))
    return round(exp + random.uniform(0.0, 0.25), 3)


def is_rate_limit_error(err: str) -> bool:
    low = (err or "").lower()
    return any(tok in low for tok in ("429", "resource_exhausted", "rate limit", "rate_limit", "quota"))
