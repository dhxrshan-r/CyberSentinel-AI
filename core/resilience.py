"""Graceful degradation and fault-isolation helpers."""

from __future__ import annotations

from typing import Any, Callable, Dict, TypeVar

from security.input_validation import redact_secrets

T = TypeVar("T")


def run_with_fallback(
    primary_fn: Callable[[], T],
    fallback_fn: Callable[[], T],
    *,
    label: str = "operation",
) -> Dict[str, Any]:
    """Execute primary_fn and degrade cleanly to fallback_fn on failure without swallowing error context."""
    try:
        return {"result": primary_fn(), "degraded": False, "label": label, "error": None}
    except Exception as exc:
        err = redact_secrets(f"{type(exc).__name__}: {exc}")
        return {"result": fallback_fn(), "degraded": True, "label": label, "error": err}
