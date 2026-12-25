"""Validated LangGraph shared InvestigationState, state transition guards, and structured tracing."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TypedDict

from pydantic import BaseModel, Field

VALID_STATUS_TRANSITIONS = {
    "queued": {"running", "cancelled", "failed"},
    "running": {"running", "waiting_for_approval", "completed", "failed", "cancelled"},
    "waiting_for_approval": {"running", "completed", "cancelled", "failed"},
    "completed": {"completed"},
    "failed": {"failed", "running"},
    "cancelled": {"cancelled"},
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_state_transition(current_status: str, next_status: str) -> str:
    cur = (current_status or "queued").lower()
    nxt = (next_status or "running").lower()
    allowed = VALID_STATUS_TRANSITIONS.get(cur, {"running", "failed", "cancelled"})
    if nxt not in allowed:
        raise ValueError(f"Invalid investigation state transition: '{cur}' -> '{nxt}'")
    return nxt


def configure_optional_langsmith() -> bool:
    """Enable LangSmith tracing ONLY when explicitly requested and API key is provided."""
    enabled = os.getenv("LANGCHAIN_TRACING_V2", "false").strip().lower() == "true"
    key = os.getenv("LANGCHAIN_API_KEY", "").strip()
    if enabled and key:
        return True
    # Ensure accidental tracing stays disabled when unconfigured so sensitive logs never leave host
    os.environ["LANGCHAIN_TRACING_V2"] = "false"
    return False


class TraceEventSchema(BaseModel):
    agent_name: str
    investigation_id: str
    task_objective: str
    selected_tool: str = ""
    tool_execution_status: str = "ok"
    start_timestamp: str
    end_timestamp: str
    duration_ms: float = 0.0
    input_summary: str = ""
    output_summary: str = ""
    evidence_references: List[str] = Field(default_factory=list)
    routing_decision: str = ""
    retry_count: int = 0
    error_details: Optional[str] = None
    llm_execution_mode: str = "deterministic_fallback"


def build_trace_event(
    *,
    agent_name: str,
    investigation_id: str,
    task_objective: str,
    start_ts: str,
    duration_ms: float,
    selected_tool: str = "",
    tool_execution_status: str = "ok",
    input_summary: str = "",
    output_summary: str = "",
    evidence_references: Optional[List[str]] = None,
    routing_decision: str = "",
    retry_count: int = 0,
    error_details: Optional[str] = None,
    llm_execution_mode: str = "deterministic_fallback",
) -> Dict[str, Any]:
    return TraceEventSchema(
        agent_name=agent_name,
        investigation_id=investigation_id,
        task_objective=task_objective,
        selected_tool=selected_tool,
        tool_execution_status=tool_execution_status,
        start_timestamp=start_ts,
        end_timestamp=utc_now(),
        duration_ms=round(float(duration_ms), 2),
        input_summary=input_summary[:240],
        output_summary=output_summary[:320],
        evidence_references=(evidence_references or [])[:10],
        routing_decision=routing_decision,
        retry_count=retry_count,
        error_details=error_details,
        llm_execution_mode=llm_execution_mode,
    ).model_dump()


class InvestigationState(TypedDict, total=False):
    # Required Task 3 fields (29)
    investigation_id: str
    incident_id: str
    investigation_objective: str
    incident_type: str
    current_status: str
    investigation_plan: List[Dict[str, Any]]
    completed_tasks: List[str]
    pending_tasks: List[str]
    selected_agents: List[str]
    security_events: List[Dict[str, Any]]
    normalized_features: List[Dict[str, Any]]
    ml_predictions: List[Dict[str, Any]]
    rule_based_findings: List[Dict[str, Any]]
    retrieved_evidence: List[Dict[str, Any]]
    evidence_citations: List[Dict[str, Any]]
    confirmed_findings: List[str]
    suspected_findings: List[str]
    unknown_findings: List[str]
    risk_score: int
    risk_severity: str
    recommended_actions: List[Dict[str, Any]]
    approval_status: str
    agent_execution_trace: List[Dict[str, Any]]
    tool_execution_trace: List[Dict[str, Any]]
    retry_count: int
    errors: List[str]
    execution_mode: str
    created_at: str
    updated_at: str

    # Bounded control, routing & backward-compatible payload fields
    objective: str
    events: List[Dict[str, Any]]
    raw_log_lines: List[str]
    flow_records: List[Dict[str, Any]]
    asset_importance: str
    is_demo: bool
    enable_interrupt: bool
    db_path_str: Optional[str]
    execution_path: List[str]
    routing_reason: str
    next_agent: str
    step_count: int
    plan_revisions: int
    retrieval_attempt: int
    max_agent_steps: int
    max_retrieval_retries: int
    max_plan_revisions: int
    timeout_seconds: int
    started_monotonic: float
    log_analysis: Dict[str, Any]
    historical_matches: List[Dict[str, Any]]
    incident_kind: Optional[str]
    schema_warnings: List[str]
    ml_detection: Dict[str, Any]
    traffic_classification: Optional[Dict[str, Any]]
    sigma_rules: List[Dict[str, Any]]
    confidence: float
    mitre_techniques: List[str]
    mitre_evidence: List[Dict[str, Any]]
    cve_evidence: List[Dict[str, Any]]
    cisa_kev_hits: List[Dict[str, Any]]
    hypotheses: List[str]
    unknown_information: List[str]
    investigation_summary: str
    query_classification: Dict[str, Any]
    knowledge_evidence: List[Dict[str, Any]]
    evidence_sufficient: bool
    insufficient_knowledge: bool
    evidence_validation: Dict[str, Any]
    follow_up_query: str
    severity: str
    risk_justification: List[str]
    missing_evidence: List[str]
    recommendation: str
    proposed_actions: List[Dict[str, Any]]
    response_citations: List[Dict[str, Any]]
    approval_ids: List[str]
    trace: List[str]
    incident_payload: Optional[Dict[str, Any]]
