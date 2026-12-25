"""Supervisor Agent: classifies objectives, generates structured plans, routes dynamically, and supervises execution."""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Literal

from pydantic import BaseModel, Field

from agents.llm_provider import get_llm_config, synthesize_with_llm_or_fallback
from agents.state import build_trace_event, utc_now, validate_state_transition
from tools.registry import TOOL_REGISTRY

AUTHORIZED_AGENTS = {
    "log_analysis_agent",
    "threat_detection_agent",
    "memory_retrieval_agent",
    "investigation_agent",
    "knowledge_retrieval_agent",
    "evidence_validation",
    "risk_assessment_agent",
    "response_agent",
    "approval_gate",
    "reporting_agent",
}

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)


class SupervisorPlanSchema(BaseModel):
    incident_type: Literal[
        "authentication_incident",
        "network_traffic_anomaly",
        "vulnerability_lookup",
        "historical_incident_query",
        "general_security_investigation",
        "unsupported_input",
    ]
    selected_agents: List[str] = Field(default_factory=list)
    selected_tools: List[str] = Field(default_factory=list)
    routing_reason: str = ""
    summary: str = ""


def _deterministic_classify_and_plan(state: Dict[str, Any]) -> Dict[str, Any]:
    events = state.get("security_events") or state.get("events") or []
    raw_logs = state.get("raw_log_lines") or []
    flow_records = state.get("flow_records") or []
    objective = str(state.get("investigation_objective") or state.get("objective") or "").strip()
    obj_low = objective.lower()

    has_events = bool(events or raw_logs)
    has_flows = bool(flow_records)
    has_cve_or_mitre = bool(CVE_RE.search(objective) or MITRE_RE.search(objective))

    # Detect completely empty / unsupported input
    if not has_events and not has_flows and not objective:
        return {
            "incident_type": "unsupported_input",
            "selected_agents": [],
            "selected_tools": [],
            "routing_reason": "No security events, network flow records, or investigation objective provided.",
            "plan": [],
        }

    if not has_events and not has_flows:
        if any(k in obj_low for k in ["historical", "past incident", "previous incident"]):
            agents = ["memory_retrieval_agent", "investigation_agent", "reporting_agent"]
            tools = ["retrieve_historical_incidents", "retrieve_mitre_technique", "generate_incident_report"]
            return {
                "incident_type": "historical_incident_query",
                "selected_agents": agents,
                "selected_tools": tools,
                "routing_reason": "Objective requests historical incident context without new raw telemetry; routing directly to Memory Retrieval -> Investigation -> Reporting.",
                "plan": [{"step": i + 1, "agent": a, "status": "pending"} for i, a in enumerate(agents)],
            }
        if has_cve_or_mitre or any(k in obj_low for k in ["cve", "mitre", "vulnerability", "kev", "nist", "owasp", "sigma"]):
            has_asset_ctx = state.get("asset_importance", "standard") != "standard" or "asset" in obj_low or "risk" in obj_low
            agents = ["knowledge_retrieval_agent", "evidence_validation"]
            if has_asset_ctx:
                agents.append("risk_assessment_agent")
            agents.append("reporting_agent")
            tools = ["search_security_knowledge", "lookup_cve", "check_cisa_kev", "retrieve_mitre_technique", "validate_evidence", "generate_incident_report"]
            return {
                "incident_type": "vulnerability_lookup",
                "selected_agents": agents,
                "selected_tools": tools,
                "routing_reason": "Vulnerability/knowledge lookup objective; skipping Log Analysis and ML Threat Detection.",
                "plan": [{"step": i + 1, "agent": a, "status": "pending"} for i, a in enumerate(agents)],
            }
        if len(objective) < 5 or all(ch in "?.,! " for ch in objective):
            return {
                "incident_type": "unsupported_input",
                "selected_agents": [],
                "selected_tools": [],
                "routing_reason": "Unsupported or ambiguous objective requiring clarification.",
                "plan": [],
            }

    if has_flows and not has_events:
        agents = [
            "threat_detection_agent",
            "investigation_agent",
            "knowledge_retrieval_agent",
            "evidence_validation",
            "risk_assessment_agent",
            "response_agent",
            "approval_gate",
            "reporting_agent",
        ]
        tools = [
            "validate_network_features",
            "classify_network_traffic",
            "search_security_knowledge",
            "validate_evidence",
            "calculate_incident_risk",
            "generate_defensive_recommendations",
            "request_human_approval",
            "generate_incident_report",
        ]
        return {
            "incident_type": "network_traffic_anomaly",
            "selected_agents": agents,
            "selected_tools": tools,
            "routing_reason": "Network flow telemetry provided without system logs; bypassing Log Analysis and starting at Threat Detection.",
            "plan": [{"step": i + 1, "agent": a, "status": "pending"} for i, a in enumerate(agents)],
        }

    # Authentication / mixed security log telemetry
    auth_like = any(e.get("event") in {"login_failed", "login_success", "sensitive_access"} for e in events) or any(
        k in obj_low for k in ["login", "auth", "ssh", "brute", "credential"]
    )
    inc_type = "authentication_incident" if auth_like else "general_security_investigation"
    agents = [
        "log_analysis_agent",
        "threat_detection_agent",
        "investigation_agent",
        "knowledge_retrieval_agent",
        "evidence_validation",
        "risk_assessment_agent",
        "response_agent",
        "approval_gate",
        "reporting_agent",
    ]
    tools = [
        "analyze_security_logs",
        "evaluate_detection_rules",
        "detect_network_anomaly",
        "retrieve_mitre_technique",
        "search_security_knowledge",
        "validate_evidence",
        "calculate_incident_risk",
        "generate_defensive_recommendations",
        "request_human_approval",
        "generate_incident_report",
    ]
    return {
        "incident_type": inc_type,
        "selected_agents": agents,
        "selected_tools": tools,
        "routing_reason": f"Security telemetry requires full log parsing, ML/rule detection, threat intel correlation, risk, and approval-gated response ({inc_type}).",
        "plan": [{"step": i + 1, "agent": a, "status": "pending"} for i, a in enumerate(agents)],
    }


def supervisor_plan_node(state: Dict[str, Any]) -> Dict[str, Any]:
    """Supervisor Agent initial planning node: validates state, plans path, sets execution mode."""
    t0 = time.perf_counter()
    start_ts = utc_now()
    inv_id = state.get("investigation_id", "inv_unknown")
    objective = state.get("investigation_objective") or state.get("objective") or "security_investigation"
    llm_cfg = get_llm_config()

    det = _deterministic_classify_and_plan(state)
    exec_mode = "deterministic_fallback"

    # Optional structured LLM planning strictly constrained to AUTHORIZED_AGENTS & TOOL_REGISTRY
    if llm_cfg["api_key_configured"] and det["incident_type"] != "unsupported_input":
        facts = (
            f"Objective: {objective}\n"
            f"Events count: {len(state.get('security_events') or state.get('events') or [])}, "
            f"Flows count: {len(state.get('flow_records') or [])}\n"
            f"Authorized agents: {sorted(AUTHORIZED_AGENTS)}\n"
            f"Authorized tools: {[t['name'] for t in TOOL_REGISTRY.list_tools()]}\n"
            f"Default plan: {det['incident_type']} -> {det['selected_agents']}"
        )
        _summary, llm_mode, parsed = synthesize_with_llm_or_fallback(
            "Supervisor Agent",
            facts,
            det["routing_reason"],
            schema_cls=SupervisorPlanSchema,
        )
        if llm_mode == "llm" and parsed:
            valid_agents = [a for a in parsed.get("selected_agents", []) if a in AUTHORIZED_AGENTS]
            valid_tools = [t for t in parsed.get("selected_tools", []) if TOOL_REGISTRY.has_tool(t)]
            if valid_agents and "reporting_agent" in valid_agents:
                det["selected_agents"] = valid_agents
                det["plan"] = [{"step": i + 1, "agent": a, "status": "pending"} for i, a in enumerate(valid_agents)]
                if valid_tools:
                    det["selected_tools"] = valid_tools
                det["routing_reason"] = parsed.get("routing_reason") or det["routing_reason"]
                det["incident_type"] = parsed.get("incident_type") or det["incident_type"]
                exec_mode = "llm_agentic"
            else:
                exec_mode = "hybrid_execution"
        elif llm_mode == "llm":
            exec_mode = "hybrid_execution"

    next_status = validate_state_transition(state.get("current_status", "queued"), "running")
    pending = list(det["selected_agents"])
    next_agent = pending[0] if pending else "unsupported_handler"

    tr_ev = build_trace_event(
        agent_name="Supervisor Agent",
        investigation_id=inv_id,
        task_objective=f"Classify & plan investigation ({objective})",
        start_ts=start_ts,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
        input_summary=f"events={len(state.get('events', []))}, flows={len(state.get('flow_records', []))}",
        output_summary=f"type={det['incident_type']}, path={pending}",
        routing_decision=f"route -> {next_agent} ({det['routing_reason']})",
        llm_execution_mode=exec_mode,
    )

    trace_list = list(state.get("trace", []))
    trace_list.append(f"Supervisor Agent ({exec_mode}): incident_type={det['incident_type']}, path={pending}")

    return {
        "current_status": next_status,
        "incident_type": det["incident_type"],
        "investigation_plan": det["plan"],
        "selected_agents": det["selected_agents"],
        "pending_tasks": pending,
        "completed_tasks": [],
        "execution_path": [],
        "routing_reason": det["routing_reason"],
        "next_agent": next_agent,
        "execution_mode": exec_mode,
        "step_count": 1,
        "plan_revisions": 0,
        "retrieval_attempt": 0,
        "retry_count": 0,
        "errors": list(state.get("errors", [])),
        "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
        "tool_execution_trace": list(state.get("tool_execution_trace", [])),
        "trace": trace_list,
        "updated_at": utc_now(),
    }


def supervisor_dispatch_node(state: Dict[str, Any]) -> Dict[str, Any]:
    """Supervisor dispatcher: checks limits, updates completed/pending tasks, handles bounded replanning."""
    t0 = time.perf_counter()
    start_ts = utc_now()
    inv_id = state.get("investigation_id", "inv_unknown")
    step = int(state.get("step_count", 1)) + 1
    max_steps = int(state.get("max_agent_steps", 20))
    timeout_s = int(state.get("timeout_seconds", 120))
    elapsed_s = time.monotonic() - float(state.get("started_monotonic", time.monotonic()))
    exec_mode = state.get("execution_mode", "deterministic_fallback")

    pending = list(state.get("pending_tasks", []))
    completed = list(state.get("completed_tasks", []))
    plan = list(state.get("investigation_plan", []))
    revisions = int(state.get("plan_revisions", 0))
    max_revisions = int(state.get("max_plan_revisions", 3))
    max_ret = int(state.get("max_retrieval_retries", 3))
    ret_attempt = int(state.get("retrieval_attempt", 0))
    errors = list(state.get("errors", []))

    # Enforce step & timeout limits
    if step > max_steps or elapsed_s > timeout_s:
        msg = f"Bounded limit reached (steps={step}/{max_steps}, elapsed={elapsed_s:.1f}s/{timeout_s}s); finalizing report."
        errors.append(msg)
        next_agent = "reporting_agent" if "reporting_agent" not in completed else "finish"
        tr_ev = build_trace_event(
            agent_name="Supervisor Agent",
            investigation_id=inv_id,
            task_objective="Enforce execution limits",
            start_ts=start_ts,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            output_summary=msg,
            routing_decision=f"limit_stop -> {next_agent}",
            error_details=msg,
            llm_execution_mode=exec_mode,
        )
        return {
            "step_count": step,
            "next_agent": next_agent,
            "errors": errors,
            "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
            "updated_at": utc_now(),
        }

    # Check if Threat Detection found nothing (Benign telemetry) during normal log/flow scan
    last_done = completed[-1] if completed else ""
    if (
        last_done == "threat_detection_agent"
        and not state.get("incident_kind")
        and state.get("incident_type") in {"authentication_incident", "network_traffic_anomaly", "general_security_investigation"}
    ):
        tr_ev = build_trace_event(
            agent_name="Supervisor Agent",
            investigation_id=inv_id,
            task_objective="Evaluate detection result",
            start_ts=start_ts,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            output_summary="No rule or ML threat triggered (benign telemetry).",
            routing_decision="benign -> finish",
            llm_execution_mode=exec_mode,
        )
        return {
            "step_count": step,
            "pending_tasks": [],
            "next_agent": "finish",
            "current_status": "completed",
            "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
            "updated_at": utc_now(),
        }

    # Check Evidence Validation reflection trigger -> bounded replanning
    ev_val = state.get("evidence_validation", {})
    if last_done == "evidence_validation" and ev_val.get("needs_replan") and revisions < max_revisions and ret_attempt < max_ret:
        revisions += 1
        pending = ["knowledge_retrieval_agent", "evidence_validation"] + [a for a in pending if a not in {"knowledge_retrieval_agent", "evidence_validation"}]
        plan.append({"step": len(plan) + 1, "agent": "knowledge_retrieval_agent", "status": "replan", "revision": revisions})
        next_agent = pending[0]
        tr_ev = build_trace_event(
            agent_name="Supervisor Agent",
            investigation_id=inv_id,
            task_objective="Revise plan on insufficient evidence",
            start_ts=start_ts,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            output_summary=f"Revision {revisions}/{max_revisions}: scheduling reformulated Knowledge Retrieval.",
            routing_decision=f"replan -> {next_agent}",
            retry_count=revisions,
            llm_execution_mode=exec_mode,
        )
        trace_list = list(state.get("trace", [])) + [f"Supervisor Agent: plan revision {revisions}/{max_revisions} -> reformulate retrieval."]
        return {
            "step_count": step,
            "plan_revisions": revisions,
            "retry_count": int(state.get("retry_count", 0)) + 1,
            "pending_tasks": pending,
            "investigation_plan": plan,
            "next_agent": next_agent,
            "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
            "trace": trace_list,
            "updated_at": utc_now(),
        }

    next_agent = pending[0] if pending else "finish"
    return {
        "step_count": step,
        "next_agent": next_agent,
        "updated_at": utc_now(),
    }
