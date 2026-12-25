"""Subphase 7.1: Programmatic system audit across CyberSentinel AI architecture."""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import psutil

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _collect_packages() -> Dict[str, str]:
    targets = [
        "fastapi",
        "uvicorn",
        "pydantic",
        "xgboost",
        "scikit-learn",
        "pandas",
        "numpy",
        "pyarrow",
        "joblib",
        "langchain",
        "langchain-core",
        "langchain-google-genai",
        "langchain-ollama",
        "langgraph",
        "chromadb",
        "sentence-transformers",
        "rank-bm25",
        "reportlab",
        "psutil",
        "tenacity",
        "cachetools",
        "pip-audit",
        "bandit",
        "locust",
    ]
    installed = {d.metadata["Name"].lower(): d.version for d in importlib.metadata.distributions()}
    return {t: installed.get(t.lower(), "not_installed") for t in targets}


def _audit_sqlite(db_path: Path) -> Dict[str, Any]:
    if not db_path.exists():
        return {"exists": False, "path": str(db_path)}
    with closing(sqlite3.connect(str(db_path))) as conn:
        journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
        busy = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        tables: Dict[str, Any] = {}
        for (tbl,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
            cnt = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0]
            idxs = [r[0] for r in conn.execute(f"PRAGMA index_list('{tbl}')").fetchall()]
            tables[tbl] = {"rows": cnt, "index_count": len(idxs)}
        indexes = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index' ORDER BY name").fetchall()]
    return {
        "exists": True,
        "path": str(db_path),
        "size_bytes": db_path.stat().st_size,
        "journal_mode": journal,
        "busy_timeout_ms": busy,
        "foreign_keys": fk,
        "table_count": len(tables),
        "tables": tables,
        "index_count": len(indexes),
        "indexes": indexes,
    }


def _audit_fastapi_routes() -> List[Dict[str, Any]]:
    import app as cs_app

    routes = []
    for r in cs_app.app.routes:
        methods = sorted(m for m in getattr(r, "methods", set()) if m not in {"HEAD", "OPTIONS"})
        path = getattr(r, "path", None)
        if not path or not methods:
            continue
        dep_names = []
        dependant = getattr(r, "dependant", None)
        if dependant:
            for d in getattr(dependant, "dependencies", []):
                call = getattr(d, "call", None)
                dep_names.append(getattr(call, "__name__", str(call)))
        routes.append({
            "path": path,
            "methods": methods,
            "name": getattr(r, "name", ""),
            "dependencies": dep_names,
        })
    return sorted(routes, key=lambda x: x["path"])


def _audit_datasets() -> Dict[str, Any]:
    manifest_path = ROOT / "data" / "metadata" / "dataset_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    raw_dirs = {}
    for sub in ["cicids2017", "cicids2018", "unsw_nb15", "loghub"]:
        p = ROOT / "data" / "raw" / sub
        files = list(p.rglob("*")) if p.exists() else []
        file_list = [f for f in files if f.is_file()]
        raw_dirs[sub] = {
            "exists": p.exists(),
            "file_count": len(file_list),
            "total_size_bytes": sum(f.stat().st_size for f in file_list),
        }
    return {"raw_directories": raw_dirs, "manifest_keys": list(manifest.keys()), "manifest_datasets": manifest.get("datasets", {})}


def _audit_frontend() -> Dict[str, Any]:
    dist_dir = ROOT / "frontend" / "dist"
    assets_dir = dist_dir / "assets"
    pkg = json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    js_assets = []
    css_assets = []
    if assets_dir.exists():
        for f in sorted(assets_dir.iterdir()):
            if f.suffix == ".js":
                js_assets.append({"file": f.name, "size_bytes": f.stat().st_size})
            elif f.suffix == ".css":
                css_assets.append({"file": f.name, "size_bytes": f.stat().st_size})
    return {
        "package_version": pkg.get("version"),
        "dependencies": pkg.get("dependencies", {}),
        "dist_exists": dist_dir.exists(),
        "js_assets": js_assets,
        "total_js_bytes": sum(a["size_bytes"] for a in js_assets),
        "css_assets": css_assets,
        "total_css_bytes": sum(a["size_bytes"] for a in css_assets),
    }


def _audit_chromadb() -> Dict[str, Any]:
    from rag.vector_store import get_collection_stats

    return get_collection_stats()


def _audit_models() -> Dict[str, Any]:
    from ml.predict import get_active_dataset_key, list_available_models

    models_dir = ROOT / "models"
    meta_path = models_dir / "model_metadata.json"
    eval_path = models_dir / "evaluation_metrics.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    ev = json.loads(eval_path.read_text(encoding="utf-8")) if eval_path.exists() else {}
    return {
        "active_dataset": get_active_dataset_key(),
        "available_models": list_available_models(),
        "best_model": meta.get("best_model"),
        "model_version": meta.get("model_version"),
        "calibrated": bool(meta.get("calibrated", False)),
        "best_test_metrics_summary": {
            k: ev.get("best_test_metrics", {}).get(k)
            for k in ["accuracy", "f1_weighted", "f1_macro", "false_positive_rate", "false_negative_rate", "inference_latency_ms_per_sample"]
        },
    }


def main() -> int:
    from tools.registry import TOOL_REGISTRY

    mem = psutil.virtual_memory()
    routes = _audit_fastapi_routes()
    audit = {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "os": platform.platform(),
            "python": platform.python_version(),
            "cpu_logical": psutil.cpu_count(logical=True),
            "cpu_physical": psutil.cpu_count(logical=False),
            "ram_total_gb": round(mem.total / (1024**3), 2),
            "ram_available_gb": round(mem.available / (1024**3), 2),
            "gemini_key_configured": bool(os.getenv("GEMINI_API_KEY", "").strip()),
        },
        "python_packages": _collect_packages(),
        "sqlite_database": _audit_sqlite(ROOT / "sentinel.db"),
        "fastapi": {
            "route_count": len(routes),
            "routes": routes,
            "unprotected_get_or_post_routes": [r["path"] for r in routes if not r["dependencies"]],
        },
        "registered_tools": list(TOOL_REGISTRY._tools.keys()),
        "chromadb": _audit_chromadb(),
        "ml_models": _audit_models(),
        "datasets": _audit_datasets(),
        "frontend": _audit_frontend(),
        "identified_bottlenecks": [
            "Cold import & warmup loads SentenceTransformers/LangGraph (~15-70s cold module import on Windows CPU).",
            "Unseen capture-day ML attack recall is critically low (0.69%-2.57% in Phase 5 LODO) and probabilities are uncalibrated.",
            "Live Gemini agent investigations make multiple sequential LLM calls without bounded reusable LLM response cache or parallel read-only tool fan-out.",
            "RAG retrieval lacks an explicit multi-level query-embedding and hybrid-result TTL/LRU cache and runs sequential collection vector queries.",
            "Frontend production bundle is 932.47 KB in a single chunk without React.lazy route splitting or manual vendor/chart/xyflow chunking.",
            "SQLite lacks comprehensive composite indexes for events/alerts/investigations, rate limiting middleware, CSRF/security response headers, and automated backup verification.",
        ],
    }

    out_dir = ROOT / "reports" / "phase7"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "system_audit.json"
    out_path.write_text(json.dumps(audit, indent=2), encoding="utf-8")
    print(f"Wrote {out_path} (routes={len(routes)}, kb_docs={audit['chromadb'].get('total_documents')}, frontend_js_kb={round(audit['frontend']['total_js_bytes']/1024, 2)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
