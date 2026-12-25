"""Phase 4 Task 1: Audit existing agent architecture, routing, LLM usage, tools, and persistence."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from agents.llm_provider import get_llm_config

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "reports"


def audit_agent_architecture(save_path: Path | None = None) -> Dict[str, Any]:
    """Inspect Phase 3 agent workflow, state, tools, persistence, and APIs, and write audit JSON."""
    orch_text = (ROOT / "agents" / "orchestrator.py").read_text(encoding="utf-8", errors="ignore")
    app_text = (ROOT / "app.py").read_text(encoding="utf-8", errors="ignore")
    llm_cfg = get_llm_config()

    audit = {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "baseline_summary": {
            "orchestrator_file": "agents/orchestrator.py",
            "uses_langgraph_stategraph": "StateGraph" in orch_text,
            "current_routing_pattern": "Mostly fixed linear pipeline with 2 conditional gates (detection gate + retrieval retry loop)",
            "has_dynamic_supervisor_planner": False,
            "has_langgraph_checkpointer": "checkpointer=" in orch_text,
            "has_interrupt_approval_resume": "interrupt(" in orch_text,
            "has_centralized_tool_registry": (ROOT / "tools" / "registry.py").exists(),
            "has_background_investigation_jobs": "/api/investigations/start" in app_text,
            "has_sse_stream": "/stream" in app_text,
        },
        "llm_vs_deterministic_breakdown": {
            "configured_provider": llm_cfg["provider"],
            "configured_model": llm_cfg["model"],
            "api_key_configured": llm_cfg["api_key_configured"],
            "active_mode": "llm" if llm_cfg["api_key_configured"] else "deterministic_fallback",
            "operations_supporting_llm": [
                "InvestigationAgent (confirmed/suspected/unknown synthesis)",
                "ResponseAgent (grounded recommendation summary)",
            ],
            "operations_currently_deterministic_only": [
                "Orchestrator routing & planning (no dynamic LLM/structured plan generator yet)",
                "LogAnalysisAgent (rule/regex + LogHub matching)",
                "ThreatDetectionAgent (XGBoost/IsolationForest + Sigma + rule thresholds)",
                "KnowledgeRetrievalAgent (rule-based query classification + hybrid RRF)",
                "RiskAssessmentAgent (deterministic multi-factor scoring)",
            ],
        },
        "gaps_identified_for_phase4": [
            "Orchestrator runs all 7 downstream nodes sequentially on any alert instead of dynamically selecting minimal agent paths by objective (auth, network, CVE, historical, insufficient).",
            "No validated Supervisor plan object (investigation_plan, completed_tasks, pending_tasks, selected_agents, retry_count, tool_execution_trace).",
            "No centralized typed ToolRegistry with permissions, retry policy, and unified audit log across all 15 defensive tools.",
            "No dedicated EvidenceValidation stage checking contradictions, unsupported conclusions, policy violations, and triggering bounded replanning.",
            "No durable LangGraph SQLite checkpointer for save/resume, interrupted approval checkpoints, or process-restart recovery.",
            "No dedicated background investigation queue with SSE streaming and persistent approval gateway (/api/investigations/*, /api/approvals/*).",
            "XGBoost 99.90% sample accuracy needs temporal holdout, capture-day separation, and related-flow grouping generalization audit.",
            "RAG benchmark needs 20+ additional unseen independently validated queries separated from the original 32-query set.",
        ],
    }

    target = save_path or (REPORTS_DIR / "agent_architecture_audit.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(audit, indent=2), encoding="utf-8")
    return audit


if __name__ == "__main__":
    out = audit_agent_architecture()
    print(json.dumps(out, indent=2))
