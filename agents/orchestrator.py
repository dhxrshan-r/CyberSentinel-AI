"""LangGraph Supervisor-Driven Agentic AI Orchestrator with SQLite Checkpointing & Human Interrupts."""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from agents.approvals import decide_approval, save_investigation_record
from agents.checkpointer import SQLiteCheckpointSaver
from agents.performance import finish_metrics_scope, start_metrics_scope
from agents.investigation_agent import run_investigation_agent
from agents.knowledge_retrieval_agent import run_knowledge_retrieval_agent
from agents.log_analysis_agent import run_log_analysis_agent
from agents.reporting_agent import run_reporting_agent
from agents.response_agent import run_response_agent
from agents.risk_assessment_agent import run_risk_assessment_agent
from agents.state import (
    InvestigationState,
    build_trace_event,
    configure_optional_langsmith,
    utc_now,
    validate_state_transition,
)
from agents.supervisor import supervisor_dispatch_node, supervisor_plan_node
from agents.threat_detection_agent import run_threat_detection_agent
from tools.registry import TOOL_REGISTRY

ROOT = Path(__file__).resolve().parent.parent
AGENT_CFG_PATH = ROOT / "config" / "agent_config.yaml"
AGENT_LOG = ROOT / "logs" / "agent_execution.jsonl"


def _load_limits() -> Dict[str, int]:
    defaults = {
        "max_agent_steps": 20,
        "max_retrieval_retries": 3,
        "max_plan_revisions": 3,
        "timeout_seconds": 120,
    }
    try:
        with open(AGENT_CFG_PATH, "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        ag = cfg.get("agents", {})
        rg = cfg.get("rag", {})
        defaults["max_agent_steps"] = int(os.getenv("MAX_AGENT_STEPS", ag.get("max_agent_steps", 20)))
        defaults["max_retrieval_retries"] = int(os.getenv("MAX_RETRIEVAL_RETRIES", rg.get("max_retrieval_retries", 3)))
        defaults["max_plan_revisions"] = int(os.getenv("MAX_PLAN_REVISIONS", ag.get("max_plan_revisions", 3)))
        defaults["timeout_seconds"] = int(os.getenv("INVESTIGATION_TIMEOUT_SECONDS", ag.get("investigation_timeout_seconds", 120)))
    except Exception:
        pass
    return defaults


def _mark_task_done(state: Dict[str, Any], agent_key: str) -> Dict[str, Any]:
    pending = [x for x in state.get("pending_tasks", []) if x != agent_key]
    completed = list(state.get("completed_tasks", []))
    if agent_key not in completed:
        completed.append(agent_key)
    path = list(state.get("execution_path", [])) + [agent_key]
    plan = []
    for item in state.get("investigation_plan", []):
        copy_item = dict(item)
        if copy_item.get("agent") == agent_key and copy_item.get("status") in {"pending", "replan"}:
            copy_item["status"] = "done"
        plan.append(copy_item)
    return {
        "pending_tasks": pending,
        "completed_tasks": completed,
        "execution_path": path,
        "investigation_plan": plan,
        "updated_at": utc_now(),
    }


def _wrap_agent_node(
    agent_key: str,
    display_name: str,
    task_objective: str,
    selected_tool: str,
    fn,
):
    def _node(state: InvestigationState) -> Dict[str, Any]:
        t0 = time.perf_counter()
        start_ts = utc_now()
        inv_id = state.get("investigation_id", "inv_unknown")
        exec_mode = state.get("execution_mode", "deterministic_fallback")
        try:
            out = fn(dict(state)) or {}
            err_msg = None
            tool_status = "ok"
        except Exception as exc:
            out = {"errors": list(state.get("errors", [])) + [f"{display_name}: {exc}"]}
            err_msg = str(exc)
            tool_status = "error"

        # Merge tool audit from registry where applicable & build agent execution trace
        dur = (time.perf_counter() - t0) * 1000.0
        citations = out.get("knowledge_evidence") or out.get("mitre_evidence") or out.get("response_citations") or []
        ev_refs = [str(c.get("source_url") or c.get("document_id") or "") for c in citations[:5] if isinstance(c, dict)]

        tr_ev = build_trace_event(
            agent_name=display_name,
            investigation_id=inv_id,
            task_objective=task_objective,
            selected_tool=selected_tool,
            tool_execution_status=tool_status,
            start_ts=start_ts,
            duration_ms=dur,
            input_summary=f"kind={state.get('incident_kind')}, events={len(state.get('events', []))}",
            output_summary=f"keys={list(out.keys())[:6]}",
            evidence_references=ev_refs,
            routing_decision="return -> supervisor_dispatch",
            retry_count=int(state.get("retry_count", 0)),
            error_details=err_msg,
            llm_execution_mode=exec_mode,
        )

        # Keep standardized State fields synchronized
        if "knowledge_evidence" in out:
            out["retrieved_evidence"] = out["knowledge_evidence"]
            out["evidence_citations"] = out["knowledge_evidence"]
        if "proposed_actions" in out:
            out["recommended_actions"] = out["proposed_actions"]
        if "severity" in out:
            out["risk_severity"] = out["severity"]
        if "unknown_information" in out:
            out["unknown_findings"] = out["unknown_information"]

        task_updates = _mark_task_done(state, agent_key)
        return {
            **out,
            **task_updates,
            "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
        }

    return _node


def _memory_retrieval_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.perf_counter()
    start_ts = utc_now()
    inv_id = state.get("investigation_id", "inv_unknown")
    query = state.get("investigation_objective") or state.get("objective") or "historical incident"
    pkg = TOOL_REGISTRY.invoke(
        "retrieve_historical_incidents",
        {"query": query, "top_k": 5},
        granted_permissions={"rag_read"},
        investigation_id=inv_id,
        agent_name="Memory Retrieval Agent",
    )
    hits = pkg["result"].get("results", [])
    tr_ev = build_trace_event(
        agent_name="Memory Retrieval Agent",
        investigation_id=inv_id,
        task_objective="Retrieve historical incident summaries",
        selected_tool="retrieve_historical_incidents",
        tool_execution_status=pkg["audit"]["tool_execution_status"],
        start_ts=start_ts,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
        input_summary=query,
        output_summary=f"retrieved {len(hits)} historical records",
        evidence_references=[h.get("source_url", "") for h in hits],
        routing_decision="return -> supervisor_dispatch",
        llm_execution_mode=state.get("execution_mode", "deterministic_fallback"),
    )
    trace_list = list(state.get("trace", [])) + [f"Memory Retrieval Agent: retrieved {len(hits)} historical records."]
    return {
        "incident_kind": state.get("incident_kind") or "Historical incident inquiry",
        "historical_matches": hits,
        "knowledge_evidence": hits,
        "retrieved_evidence": hits,
        "evidence_citations": hits,
        "evidence_sufficient": len(hits) > 0,
        **_mark_task_done(state, "memory_retrieval_agent"),
        "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
        "tool_execution_trace": list(state.get("tool_execution_trace", [])) + [pkg["audit"]],
        "trace": trace_list,
    }


def _evidence_validation_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.perf_counter()
    start_ts = utc_now()
    inv_id = state.get("investigation_id", "inv_unknown")
    cits = state.get("evidence_citations") or state.get("knowledge_evidence") or []

    # Default incident_kind for standalone vulnerability lookup path
    inc_kind = state.get("incident_kind")
    if not inc_kind and state.get("incident_type") == "vulnerability_lookup":
        inc_kind = f"Vulnerability intelligence inquiry ({state.get('investigation_objective', '')[:60]})"

    pkg = TOOL_REGISTRY.invoke(
        "validate_evidence",
        {
            "incident_kind": inc_kind,
            "confirmed_findings": state.get("confirmed_findings", []),
            "suspected_findings": state.get("suspected_findings", []),
            "rule_based_findings": state.get("rule_based_findings", []),
            "ml_predictions": state.get("ml_predictions", []),
            "evidence_citations": cits,
            "recommended_actions": state.get("recommended_actions", []),
            "pending_tasks": state.get("pending_tasks", []),
        },
        granted_permissions={"risk_compute"},
        investigation_id=inv_id,
        agent_name="Evidence Validation",
    )
    ev_res = pkg["result"]
    tr_ev = build_trace_event(
        agent_name="Evidence Validation",
        investigation_id=inv_id,
        task_objective="Validate citations, contradictions, and policies",
        selected_tool="validate_evidence",
        tool_execution_status=pkg["audit"]["tool_execution_status"],
        start_ts=start_ts,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
        output_summary=f"is_valid={ev_res.get('is_valid')}, needs_replan={ev_res.get('needs_replan')}, cit_rate={ev_res.get('citation_correctness')}",
        routing_decision="return -> supervisor_dispatch",
        llm_execution_mode=state.get("execution_mode", "deterministic_fallback"),
    )
    trace_list = list(state.get("trace", [])) + [
        f"Evidence Validation: valid={ev_res.get('is_valid')}, needs_replan={ev_res.get('needs_replan')}, "
        f"contradictions={len(ev_res.get('contradictions', []))}, policy_violations={len(ev_res.get('policy_violations', []))}."
    ]
    return {
        "incident_kind": inc_kind,
        "evidence_validation": ev_res,
        **_mark_task_done(state, "evidence_validation"),
        "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
        "tool_execution_trace": list(state.get("tool_execution_trace", [])) + [pkg["audit"]],
        "trace": trace_list,
    }


def _approval_gate_node(state: InvestigationState) -> Dict[str, Any]:
    """Create persistent human approval items and optionally interrupt LangGraph thread until resumed."""
    t0 = time.perf_counter()
    start_ts = utc_now()
    inv_id = state.get("investigation_id", "inv_unknown")
    inc_id = state.get("incident_id", inv_id)
    actions = state.get("recommended_actions") or state.get("proposed_actions") or []

    pkg = TOOL_REGISTRY.invoke(
        "request_human_approval",
        {
            "investigation_id": inv_id,
            "incident_id": inc_id,
            "actions": actions,
            "db_path": state.get("db_path_str"),
        },
        granted_permissions={"approval_queue"},
        investigation_id=inv_id,
        agent_name="Approval Gateway",
        use_idempotency_cache=False,
    )
    res = pkg["result"]
    approval_ids = res.get("approval_ids", [])
    approval_status = res.get("status", "NotRequired")

    if res.get("requires_human_approval") and state.get("enable_interrupt", False):
        # Interrupt graph cleanly at durable checkpoint until analyst submits decision via Command(resume=...)
        human_reply = interrupt(
            {
                "investigation_id": inv_id,
                "incident_id": inc_id,
                "approval_ids": approval_ids,
                "requested_actions": [a for a in actions if a.get("requires_human_approval")],
            }
        )
        if isinstance(human_reply, dict):
            decision = str(human_reply.get("decision", "Approved"))
            analyst_id = str(human_reply.get("analyst_id", "local_analyst"))
            comments = str(human_reply.get("comments", ""))
            approval_status = decision
            db_arg = Path(state["db_path_str"]) if state.get("db_path_str") else None
            for aid in approval_ids:
                try:
                    decide_approval(aid, decision, analyst_id=analyst_id, comments=comments, db_path=db_arg)
                except RuntimeError:
                    # Already transitioned by REST endpoint before graph resume
                    pass

    tr_ev = build_trace_event(
        agent_name="Approval Gateway",
        investigation_id=inv_id,
        task_objective="Enforce human-in-the-loop approval for high-impact actions",
        selected_tool="request_human_approval",
        tool_execution_status=pkg["audit"]["tool_execution_status"],
        start_ts=start_ts,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
        output_summary=f"approval_status={approval_status}, approval_ids={approval_ids}",
        routing_decision="return -> supervisor_dispatch",
        llm_execution_mode=state.get("execution_mode", "deterministic_fallback"),
    )
    trace_list = list(state.get("trace", [])) + [
        f"Approval Gateway: status={approval_status}, approval_ids={approval_ids} (executed=False; simulation only)."
    ]
    return {
        "approval_ids": approval_ids,
        "approval_status": approval_status,
        **_mark_task_done(state, "approval_gate"),
        "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
        "tool_execution_trace": list(state.get("tool_execution_trace", [])) + [pkg["audit"]],
        "trace": trace_list,
    }


def _unsupported_handler_node(state: InvestigationState) -> Dict[str, Any]:
    inv_id = state.get("investigation_id", "inv_unknown")
    reason = state.get("routing_reason") or "Input lacked actionable security telemetry or a valid investigation objective."
    payload = {
        "id": inv_id,
        "kind": "Unsupported or Insufficient Input",
        "incident_summary": reason,
        "score": 0,
        "severity": "Low",
        "confidence": 0.0,
        "confidence_is_calibrated": False,
        "execution_mode": state.get("execution_mode", "deterministic_fallback"),
        "events": state.get("events", []),
        "anomaly": False,
        "confirmed_findings": [],
        "suspected_findings": [],
        "unknown_information": [reason],
        "known_uncertainties": [reason],
        "source_citations": [],
        "knowledge": [],
        "recommendation": "Provide structured security logs, network flow features, CVE/MITRE IDs, or a clearer objective.",
        "proposed_actions": [],
        "approval_status": "NotRequired",
        "trace": list(state.get("trace", [])) + [f"Input Validation: {reason}"],
    }
    return {
        "current_status": validate_state_transition(state.get("current_status", "running"), "completed"),
        "incident_payload": payload,
        "unknown_findings": [reason],
        "execution_path": list(state.get("execution_path", [])) + ["unsupported_handler"],
        "pending_tasks": [],
        "updated_at": utc_now(),
    }


def _reporting_wrapper_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.perf_counter()
    start_ts = utc_now()
    inv_id = state.get("investigation_id", "inv_unknown")
    out = run_reporting_agent(dict(state))
    payload = out.get("incident_payload")
    if payload is not None:
        payload["investigation_id"] = inv_id
        payload["incident_type"] = state.get("incident_type")
        payload["execution_path"] = list(state.get("execution_path", [])) + ["reporting_agent"]
        payload["routing_reason"] = state.get("routing_reason", "")
        payload["approval_status"] = state.get("approval_status", "Pending")
        payload["approval_ids"] = state.get("approval_ids", [])
        payload["evidence_validation"] = state.get("evidence_validation", {})
        payload["agent_execution_trace"] = state.get("agent_execution_trace", [])
        payload["tool_execution_trace"] = state.get("tool_execution_trace", [])

    tr_ev = build_trace_event(
        agent_name="Reporting Agent",
        investigation_id=inv_id,
        task_objective="Compile comprehensive structured report and traces",
        selected_tool="generate_incident_report",
        start_ts=start_ts,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
        output_summary=f"report_ready={payload is not None}",
        routing_decision="finish",
        llm_execution_mode=state.get("execution_mode", "deterministic_fallback"),
    )
    return {
        **out,
        **_mark_task_done(state, "reporting_agent"),
        "current_status": validate_state_transition(state.get("current_status", "running"), "completed"),
        "agent_execution_trace": list(state.get("agent_execution_trace", [])) + [tr_ev],
    }


def _route_from_supervisor(state: InvestigationState) -> str:
    nxt = state.get("next_agent", "finish")
    if nxt in {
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
        "unsupported_handler",
    }:
        return nxt
    return "finish"


def build_investigation_graph(checkpointer: Optional[SQLiteCheckpointSaver] = None):
    graph = StateGraph(InvestigationState)
    graph.add_node("supervisor_plan", supervisor_plan_node)
    graph.add_node("supervisor_dispatch", supervisor_dispatch_node)

    graph.add_node(
        "log_analysis_agent",
        _wrap_agent_node("log_analysis_agent", "Log Analysis Agent", "Parse and normalize security logs", "analyze_security_logs", run_log_analysis_agent),
    )
    graph.add_node(
        "threat_detection_agent",
        _wrap_agent_node("threat_detection_agent", "Threat Detection Agent", "Run ML inference & detection rules", "classify_network_traffic", run_threat_detection_agent),
    )
    graph.add_node("memory_retrieval_agent", _memory_retrieval_node)
    graph.add_node(
        "investigation_agent",
        _wrap_agent_node("investigation_agent", "Investigation Agent", "Correlate evidence & map MITRE/CVE", "retrieve_mitre_technique", run_investigation_agent),
    )
    graph.add_node(
        "knowledge_retrieval_agent",
        _wrap_agent_node("knowledge_retrieval_agent", "Knowledge Retrieval Agent", "Execute hybrid RAG search", "search_security_knowledge", run_knowledge_retrieval_agent),
    )
    graph.add_node("evidence_validation", _evidence_validation_node)
    graph.add_node(
        "risk_assessment_agent",
        _wrap_agent_node("risk_assessment_agent", "Risk Assessment Agent", "Compute explainable risk score", "calculate_incident_risk", run_risk_assessment_agent),
    )
    graph.add_node(
        "response_agent",
        _wrap_agent_node("response_agent", "Response Agent", "Generate prioritized defensive recommendations", "generate_defensive_recommendations", run_response_agent),
    )
    graph.add_node("approval_gate", _approval_gate_node)
    graph.add_node("reporting_agent", _reporting_wrapper_node)
    graph.add_node("unsupported_handler", _unsupported_handler_node)

    graph.add_edge(START, "supervisor_plan")
    route_map = {
        "log_analysis_agent": "log_analysis_agent",
        "threat_detection_agent": "threat_detection_agent",
        "memory_retrieval_agent": "memory_retrieval_agent",
        "investigation_agent": "investigation_agent",
        "knowledge_retrieval_agent": "knowledge_retrieval_agent",
        "evidence_validation": "evidence_validation",
        "risk_assessment_agent": "risk_assessment_agent",
        "response_agent": "response_agent",
        "approval_gate": "approval_gate",
        "reporting_agent": "reporting_agent",
        "unsupported_handler": "unsupported_handler",
        "finish": END,
    }
    graph.add_conditional_edges("supervisor_plan", _route_from_supervisor, route_map)
    graph.add_conditional_edges("supervisor_dispatch", _route_from_supervisor, route_map)

    for agent_node in (
        "log_analysis_agent",
        "threat_detection_agent",
        "memory_retrieval_agent",
        "investigation_agent",
        "knowledge_retrieval_agent",
        "evidence_validation",
        "risk_assessment_agent",
        "response_agent",
        "approval_gate",
    ):
        graph.add_edge(agent_node, "supervisor_dispatch")

    graph.add_edge("reporting_agent", END)
    graph.add_edge("unsupported_handler", END)
    return graph.compile(checkpointer=checkpointer)


_GRAPH_CACHE: Dict[str, Any] = {}


def get_compiled_graph(db_path: Optional[Path] = None):
    configure_optional_langsmith()
    saver = SQLiteCheckpointSaver(db_path=db_path)
    key = str(saver.db_path.resolve())
    if key not in _GRAPH_CACHE:
        _GRAPH_CACHE[key] = build_investigation_graph(checkpointer=saver)
    return _GRAPH_CACHE[key]


def clear_compiled_graph_cache() -> None:
    """Clear cached compiled LangGraph instances (useful for process-restart checkpoint tests)."""
    _GRAPH_CACHE.clear()


def _append_agent_log(state: Dict[str, Any]) -> None:
    AGENT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(AGENT_LOG, "a", encoding="utf-8") as f:
        f.write(
            json.dumps(
                {
                    "timestamp": utc_now(),
                    "investigation_id": state.get("investigation_id"),
                    "incident_type": state.get("incident_type"),
                    "incident_kind": state.get("incident_kind"),
                    "severity": state.get("severity") or state.get("risk_severity"),
                    "score": state.get("risk_score"),
                    "execution_mode": state.get("execution_mode"),
                    "execution_path": state.get("execution_path", []),
                    "retrieval_attempts": state.get("retrieval_attempt", 0),
                    "plan_revisions": state.get("plan_revisions", 0),
                    "status": state.get("current_status"),
                    "trace_steps": len(state.get("trace", [])),
                },
                default=str,
            )
            + "\n"
        )


def start_investigation_workflow(
    *,
    investigation_id: Optional[str] = None,
    incident_id: Optional[str] = None,
    events: Optional[List[Dict[str, Any]]] = None,
    raw_log_lines: Optional[List[str]] = None,
    flow_records: Optional[List[Dict[str, Any]]] = None,
    objective: str = "Analyze grouped security telemetry and produce evidence-grounded defensive recommendations",
    asset_importance: str = "standard",
    enable_interrupt: bool = True,
    is_demo: bool = False,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute a stateful, checkpointed multi-agent investigation; pauses on interrupt if human approval needed."""
    inv_id = investigation_id or f"inv_{uuid.uuid4().hex[:12]}"
    inc_id = incident_id or inv_id
    limits = _load_limits()
    now_iso = utc_now()
    t0 = time.perf_counter()

    app_graph = get_compiled_graph(db_path=db_path)
    init_state: InvestigationState = {
        "investigation_id": inv_id,
        "incident_id": inc_id,
        "investigation_objective": objective,
        "objective": objective,
        "current_status": "queued",
        "security_events": events or [],
        "events": events or [],
        "normalized_features": flow_records or [],
        "raw_log_lines": raw_log_lines or [],
        "flow_records": flow_records or [],
        "asset_importance": asset_importance,
        "is_demo": is_demo,
        "enable_interrupt": enable_interrupt,
        "db_path_str": str(db_path) if db_path else None,
        "max_agent_steps": limits["max_agent_steps"],
        "max_retrieval_retries": limits["max_retrieval_retries"],
        "max_plan_revisions": limits["max_plan_revisions"],
        "timeout_seconds": limits["timeout_seconds"],
        "started_monotonic": time.monotonic(),
        "trace": [],
        "agent_execution_trace": [],
        "tool_execution_trace": [],
        "errors": [],
        "created_at": now_iso,
        "updated_at": now_iso,
    }

    config = {"configurable": {"thread_id": inv_id}}
    perf_tok = start_metrics_scope(inv_id)
    final_state = dict(app_graph.invoke(init_state, config=config))
    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    perf_summary = finish_metrics_scope(perf_tok, dur_ms, final_state.get("execution_mode", "deterministic_fallback"))
    final_state["performance_metrics"] = perf_summary

    # Check if LangGraph paused on an interrupt (waiting for human approval)
    snap = app_graph.get_state(config)
    interrupted = bool(getattr(snap, "tasks", None) and any(getattr(t, "interrupts", None) for t in snap.tasks))
    status = "waiting_for_approval" if interrupted else (final_state.get("current_status") or "completed")
    final_state["current_status"] = status

    save_investigation_record(
        investigation_id=inv_id,
        objective=objective,
        status=status,
        execution_mode=final_state.get("execution_mode", "deterministic_fallback"),
        state_dict=final_state,
        duration_ms=dur_ms,
        db_path=db_path,
    )
    _append_agent_log(final_state)
    return final_state


def resume_investigation_workflow(
    investigation_id: str,
    decision: str = "Approved",
    analyst_id: str = "local_analyst",
    comments: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Resume a checkpointed / interrupted investigation from SQLite even across process restarts."""
    t0 = time.perf_counter()
    app_graph = get_compiled_graph(db_path=db_path)
    config = {"configurable": {"thread_id": investigation_id}}

    snap = app_graph.get_state(config)
    if not snap or not snap.values:
        raise KeyError(f"No saved checkpoint found for investigation '{investigation_id}'")

    if getattr(snap, "tasks", None) and any(getattr(t, "interrupts", None) for t in snap.tasks):
        final_state = dict(
            app_graph.invoke(
                Command(resume={"decision": decision, "analyst_id": analyst_id, "comments": comments}),
                config=config,
            )
        )
    else:
        final_state = dict(snap.values)

    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    status = final_state.get("current_status") or "completed"
    save_investigation_record(
        investigation_id=investigation_id,
        objective=final_state.get("investigation_objective", ""),
        status=status,
        execution_mode=final_state.get("execution_mode", "deterministic_fallback"),
        state_dict=final_state,
        duration_ms=dur_ms,
        db_path=db_path,
    )
    _append_agent_log(final_state)
    return final_state


def get_investigation_checkpoint_state(investigation_id: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    app_graph = get_compiled_graph(db_path=db_path)
    snap = app_graph.get_state({"configurable": {"thread_id": investigation_id}})
    if not snap or not snap.values:
        return None
    return dict(snap.values)


def run_multi_agent_investigation(
    events: List[Dict[str, Any]],
    raw_log_lines: Optional[List[str]] = None,
    flow_records: Optional[List[Dict[str, Any]]] = None,
    objective: str = "Analyze grouped security telemetry and produce evidence-grounded defensive recommendations",
    asset_importance: str = "standard",
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Backward-compatible synchronous investigation wrapper (no blocking interrupt)."""
    final_state = start_investigation_workflow(
        events=events,
        raw_log_lines=raw_log_lines,
        flow_records=flow_records,
        objective=objective,
        asset_importance=asset_importance,
        enable_interrupt=False,
        db_path=db_path,
    )
    return final_state.get("incident_payload")
