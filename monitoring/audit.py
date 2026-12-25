"""Task 1: Existing system audit for Phase 5 continuous monitoring, unknown threat detection, RAG relevance & auth."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.llm_provider import get_llm_config
from ml.predict import get_active_dataset_key, list_available_models
from rag.vector_store import get_collection_stats

REPORT_PATH = ROOT / "reports" / "monitoring_architecture_audit.json"


def run_monitoring_audit() -> Dict[str, Any]:
    app_text = (ROOT / "app.py").read_text(encoding="utf-8")
    ml_audit_p = ROOT / "reports" / "ml_generalization_audit.json"
    rag_audit_p = ROOT / "reports" / "unseen_rag_evaluation.json"
    ml_audit = json.loads(ml_audit_p.read_text(encoding="utf-8")) if ml_audit_p.exists() else {}
    rag_audit = json.loads(rag_audit_p.read_text(encoding="utf-8")) if rag_audit_p.exists() else {}

    audit = {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "reusable_components": {
            "fastapi_app": "app.py (existing CSV upload, demo, scan, SQLite sentinel.db, Phase 2 ML endpoints, Phase 3 KB endpoints, Phase 4 async investigation + SSE + approval endpoints)",
            "langgraph_supervisor": "agents/supervisor.py + agents/orchestrator.py (dynamic routing, 29-field InvestigationState, SQLiteCheckpointSaver, approval interrupt/resume)",
            "tool_registry": "tools/registry.py (15 typed permission-checked defensive tools + validate_evidence)",
            "ml_inference": f"ml/predict.py (active={get_active_dataset_key()}, available={list_available_models()})",
            "rag_vector_db": get_collection_stats(),
            "llm_provider": get_llm_config(),
        },
        "existing_monitoring_and_scheduling": {
            "background_scheduler": "Fixed 300s threading loop inside app.py lifespan calling scan() on events table only",
            "ingestion_sources": ["POST /api/upload (CSV only)", "POST /api/demo"],
            "has_windows_event_log_collector": False,
            "has_incremental_file_collector": False,
            "has_bounded_event_queue": False,
            "has_correlation_engine": "Fixed 900s (ip, account, bucket) grouping inside app.py scan()",
            "has_persistent_alerts": False,
            "has_dataset_replay_mode": False,
            "has_rbac_authentication": False,
        },
        "phase4_documented_baselines": {
            "ml_lodo_binary_fnr_range": [
                ml_audit.get("capture_day_separation_lodo", {}).get(k, {}).get("binary_attack_vs_benign_all_rows", {}).get("false_negative_rate")
                for k in sorted(ml_audit.get("capture_day_separation_lodo", {}).keys())
            ],
            "ml_external_blockers": ml_audit.get("external_dataset_blockers", {}),
            "unseen_rag_insufficient_handling": rag_audit.get("unseen_benchmark", {}).get("hybrid_retrieval", {}).get("metrics", {}).get("insufficient_evidence_handling"),
            "unseen_oov_failure_case": "unseen_oov_3 ('Proprietary ACME Quantum Firewall BIOS checksum specification') bypassed abstention by matching generic firewall/BIOS records",
        },
        "phase5_design_targets": [
            "Modular monitoring package (collectors, event_schema, event_queue, normalizer, correlation, alerts, scheduler, health_check, monitoring_service)",
            "Layered 5-tier unknown-threat detection returning explicit outcomes (known_benign, known_suspicious, anomalous_unknown, insufficient_features, unsupported_schema, uncertain_prediction)",
            "RAG query-intent & keyword/exact-ID sufficiency validation tested on a brand-new held-out set without altering historical unseen_rag_evaluation.json",
            "Local PBKDF2 authentication & Admin/Analyst/Viewer RBAC",
            "Section 6 Live Security Monitoring Centre in dashboard.html + FastAPI monitoring/event/alert/replay/auth endpoints",
        ],
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(audit, indent=2), encoding="utf-8")
    return audit


if __name__ == "__main__":
    res = run_monitoring_audit()
    print(json.dumps({"report": str(REPORT_PATH), "targets": len(res["phase5_design_targets"]), "llm": res["reusable_components"]["llm_provider"]["status_note"]}, indent=2))
