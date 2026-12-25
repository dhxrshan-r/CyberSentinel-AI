"""Response Agent: structured evidence-backed defensive recommendations with human-approval gates."""

from __future__ import annotations

from typing import Any, Dict

from pydantic import BaseModel, Field

from agents.llm_provider import _merge_execution_mode, synthesize_with_llm_or_fallback
from tools.investigation_tools import recommend_defensive_response


class ResponseSynthesisSchema(BaseModel):
    summary: str = Field(..., description="Grounded defensive response recommendation summary with cited URLs.")


def run_response_agent(state: Dict[str, Any]) -> Dict[str, Any]:
    kind = state.get("incident_kind") or "Security incident"
    severity = state.get("severity", "Medium")
    score = int(state.get("risk_score", 50))
    mitre_ids = state.get("mitre_techniques", [])

    rec_out = recommend_defensive_response(
        kind=kind,
        severity=severity,
        score=score,
        mitre_techniques=mitre_ids,
    )

    insufficient = bool(state.get("insufficient_knowledge", False)) and not rec_out.citations
    fallback_summary = rec_out.summary
    if insufficient:
        fallback_summary = (
            f"Insufficient external knowledge retrieved for {kind}. "
            "Proceed with read-only evidence verification and escalate to a human security analyst before taking containment actions."
        )

    facts = (
        f"Incident: {kind}, Severity: {severity} ({score}), MITRE: {mitre_ids}. "
        f"Actions: {[a.model_dump() for a in rec_out.actions]}. "
        f"Citations: {[c.get('source_url') for c in rec_out.citations]}."
    )
    recommendation_text, mode, _ = synthesize_with_llm_or_fallback(
        "Response Agent",
        facts,
        fallback_summary,
        schema_cls=ResponseSynthesisSchema,
    )

    merged_mode = _merge_execution_mode(state.get("execution_mode"), mode)
    trace = list(state.get("trace", []))
    high_impact_count = sum(1 for a in rec_out.actions if a.requires_human_approval)
    trace.append(
        f"Response Agent ({merged_mode}): proposed {len(rec_out.actions)} structured recommendations "
        f"({high_impact_count} requiring human approval; no live modifications executed)."
    )

    return {
        "recommendation": recommendation_text,
        "proposed_actions": [a.model_dump() for a in rec_out.actions],
        "response_citations": [c for c in rec_out.citations],
        "execution_mode": merged_mode,
        "trace": trace,
    }
