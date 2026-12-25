"""System health and readiness checks across SQLite, ChromaDB, ML models, LLM providers, Monitoring, and Disk."""

from __future__ import annotations

import os
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from agents.execution_cache import LLM_CACHE
from agents.llm_provider import get_llm_config
from agents.provider_resilience import PROVIDER_BREAKER
from ml.model_registry import get_registry_status
from ml.predict import get_active_dataset_key
from rag.cache import RAG_CACHE
from rag.index_manager import get_index_status
from rag.vector_store import get_collection_stats

ROOT = Path(__file__).resolve().parent.parent


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    return db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def _check_database(target: Path) -> Dict[str, Any]:
    if not target.exists():
        return {"status": "unavailable", "exists": False, "path": str(target)}
    try:
        with closing(sqlite3.connect(target, timeout=5)) as conn:
            qc = conn.execute("PRAGMA quick_check").fetchone()[0]
            jm = conn.execute("PRAGMA journal_mode").fetchone()[0]
            bt = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        ok = str(qc).lower() == "ok"
        return {
            "status": "healthy" if ok else "degraded",
            "exists": True,
            "quick_check": qc,
            "journal_mode": jm,
            "busy_timeout_ms": bt,
            "size_mb": round(target.stat().st_size / (1024 * 1024), 3),
        }
    except Exception as exc:
        return {"status": "unavailable", "error": f"{type(exc).__name__}: {exc}"}


def _check_vector_db() -> Dict[str, Any]:
    try:
        stats = get_collection_stats()
        idx = get_index_status()
        col_status = str(stats.get("status", "unknown"))
        total_docs = int(stats.get("total_documents", 0))
        if col_status == "not_initialized":
            health_state = "unavailable"
        elif total_docs > 0:
            health_state = "healthy"
        else:
            health_state = "degraded"
        return {
            "status": health_state,
            "collection_status": col_status,
            "persist_directory": stats.get("persist_directory"),
            "total_documents": total_docs,
            "collections": stats.get("collections", {}),
            "indexes_warmed": idx.get("indexes_warmed", False),
            "kb_version": idx.get("kb_version"),
            "rag_cache": RAG_CACHE.stats(),
        }
    except Exception as exc:
        return {"status": "unavailable", "error": f"{type(exc).__name__}: {exc}"}


def _check_ml_models() -> Dict[str, Any]:
    models_dir = ROOT / "models"
    required = ["threat_classifier.joblib", "anomaly_detector.joblib", "preprocessing_pipeline.joblib", "feature_schema.json"]
    present = {f: (models_dir / f).exists() for f in required}
    active_ds = get_active_dataset_key()
    reg = get_registry_status()
    if all(present.values()) and active_ds:
        st = "healthy"
    elif any(present.values()):
        st = "degraded"
    else:
        st = "unavailable"
    return {
        "status": st,
        "active_dataset": active_ds,
        "active_version": reg.get("active_version"),
        "artifacts_present": present,
    }


def _check_llm_provider() -> Dict[str, Any]:
    cfg = get_llm_config()
    breaker = PROVIDER_BREAKER.status()
    has_key = bool(cfg.get("api_key_configured"))
    provider = cfg.get("provider", "none")
    if breaker.get("state") == "open":
        st = "degraded"
    elif provider == "gemini" and has_key:
        st = "healthy"
    elif provider == "ollama":
        st = "healthy"
    else:
        st = "degraded"
    return {
        "status": st,
        "provider": provider,
        "model": cfg.get("model"),
        "api_key_configured": has_key,
        "execution_mode_default": "llm_agentic" if has_key and breaker.get("state") != "open" else "deterministic_fallback",
        "circuit_breaker": breaker,
        "llm_cache": LLM_CACHE.stats(),
    }


def _check_disk_space() -> Dict[str, Any]:
    usage = shutil.disk_usage(ROOT)
    free_gb = round(usage.free / (1024 ** 3), 2)
    pct_used = round((usage.used / max(usage.total, 1)) * 100.0, 2)
    st = "healthy" if free_gb >= 2.0 else ("degraded" if free_gb >= 0.25 else "unavailable")
    return {"status": st, "free_gb": free_gb, "used_percent": pct_used}


def check_system_health(
    db_path: Optional[Path] = None,
    monitoring_service: Any = None,
) -> Dict[str, Any]:
    target = _resolve_db(db_path)
    subsystems: Dict[str, Dict[str, Any]] = {
        "database": _check_database(target),
        "vector_db": _check_vector_db(),
        "ml_models": _check_ml_models(),
        "llm_provider": _check_llm_provider(),
        "disk_space": _check_disk_space(),
    }
    if monitoring_service is not None:
        try:
            q_stats = monitoring_service.queue.stats()
            subsystems["monitoring_queue"] = {"status": "healthy", **q_stats}
        except Exception as exc:
            subsystems["monitoring_queue"] = {"status": "degraded", "error": f"{type(exc).__name__}: {exc}"}
    else:
        subsystems["monitoring_queue"] = {"status": "healthy", "note": "lazy_initialized"}

    statuses = [v.get("status") for v in subsystems.values()]
    if any(s == "unavailable" for k, s in ((k, v.get("status")) for k, v in subsystems.items()) if k in {"database", "disk_space"}):
        overall = "unavailable"
    elif any(s in {"degraded", "unavailable"} for s in statuses):
        overall = "degraded"
    else:
        overall = "healthy"

    return {
        "status": overall,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "subsystems": subsystems,
    }


def check_readiness(db_path: Optional[Path] = None) -> Dict[str, Any]:
    target = _resolve_db(db_path)
    db_res = _check_database(target)
    ml_res = _check_ml_models()
    ready = db_res.get("status") == "healthy"
    return {
        "ready": ready,
        "status": "ready" if ready else "not_ready",
        "checks": {"database": db_res["status"], "ml_models": ml_res["status"]},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
