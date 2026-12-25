"""Reporting Agent: produces comprehensive 12-section incident report payloads with citations."""

from __future__ import annotations

from typing import Any, Dict, List


def run_reporting_agent(state: Dict[str, Any]) -> Dict[str, Any]:
    kind = state.get("incident_kind")
    if not kind:
        return {"incident_payload": None}

    events = state.get("events", [])
    knowledge_citations: List[Dict[str, Any]] = []
    seen_keys = set()
    for src_list in (
        state.get("knowledge_evidence", []),
        state.get("mitre_evidence", []),
        state.get("cve_evidence", []),
        state.get("cisa_kev_hits", []),
        state.get("response_citations", []),
    ):
        for item in src_list:
            url = item.get("source_url") or item.get("document_id")
            text = item.get("excerpt") or item.get("text") or ""
            if not text or not url:
                continue
            key = (url, text[:60])
            if key in seen_keys:
                continue
            seen_keys.add(key)
            knowledge_citations.append(
                {
                    "document_id": item.get("document_id", ""),
                    "document_title": item.get("document_title", ""),
                    "text": text[:450],
                    "source": f"{item.get('source_name', 'Knowledge Base')}; {url}",
                    "source_url": item.get("source_url", ""),
                    "mitre_technique_id": item.get("mitre_technique_id", ""),
                    "cve_id": item.get("cve_id", ""),
                    "retrieval_score": item.get("retrieval_score", item.get("similarity", 0.0)),
                    "is_factual_confidence": False,
                }
            )

    uncertainties = list(state.get("unknown_information", [])) + list(state.get("missing_evidence", []))
    if state.get("insufficient_knowledge"):
        uncertainties.append("Insufficient external RAG evidence matched configured threshold.")

    trace = list(state.get("trace", []))
    trace.append(
        f"Reporting Agent: assembled comprehensive incident report with {len(knowledge_citations)} verified citations "
        f"(execution_mode={state.get('execution_mode', 'deterministic_fallback')})."
    )

    payload = {
        "id": state.get("incident_id") or state.get("investigation_id"),
        "kind": kind,
        "incident_summary": state.get("investigation_summary", f"{kind} detected across {len(events)} event(s)."),
        "score": int(state.get("risk_score", 0)),
        "severity": state.get("severity", "Medium"),
        "confidence": float(state.get("confidence", 0.0)),
        "confidence_is_calibrated": False,
        "execution_mode": state.get("execution_mode", "deterministic_fallback"),
        "ip": events[0].get("ip", "0.0.0.0") if events else "0.0.0.0",
        "account": events[0].get("account", "unknown") if events else "unknown",
        "events": events,
        "anomaly": bool(state.get("ml_detection", {}).get("anomaly_detected", False)),
        "ml_detection": state.get("ml_detection", {}),
        "ml_findings": state.get("ml_predictions", []),
        "ml_predictions": state.get("ml_predictions", []),
        "rule_based_findings": state.get("rule_based_findings", []),
        "schema_warnings": state.get("schema_warnings", []),
        "traffic_classification": state.get("traffic_classification"),
        "investigation_evidence": {
            "confirmed_findings": state.get("confirmed_findings", []),
            "suspected_findings": state.get("suspected_findings", []),
            "historical_matches": state.get("historical_matches", []),
        },
        "confirmed_findings": state.get("confirmed_findings", []),
        "suspected_findings": state.get("suspected_findings", []),
        "hypotheses": state.get("suspected_findings", []),
        "unknown_information": state.get("unknown_information", []),
        "known_uncertainties": list(dict.fromkeys(uncertainties)),
        "investigation_summary": state.get("investigation_summary", ""),
        "mitre_techniques": state.get("mitre_techniques", []),
        "mitre_attack_mapping": state.get("mitre_evidence", []),
        "relevant_cve_information": state.get("cve_evidence", []) + state.get("cisa_kev_hits", []),
        "risk_assessment": {
            "score": int(state.get("risk_score", 0)),
            "severity": state.get("severity", "Medium"),
            "justification": state.get("risk_justification", []),
            "missing_evidence": state.get("missing_evidence", []),
        },
        "risk_justification": state.get("risk_justification", []),
        "missing_evidence": state.get("missing_evidence", []),
        "knowledge": knowledge_citations[:10],
        "source_citations": knowledge_citations[:10],
        "recommendation": state.get("recommendation", ""),
        "defensive_recommendations": state.get("proposed_actions", []),
        "proposed_actions": state.get("proposed_actions", []),
        "approval_status": "Pending",
        "trace": trace,
    }
    return {"incident_payload": payload, "trace": trace}
