"""Knowledge Retrieval Agent: query classification, source routing, hybrid retrieval, reformulation & citations."""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List

from rag.vector_store import COLLECTIONS
from tools.knowledge_tools import search_security_knowledge

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)


def classify_query_and_route(query: str) -> Dict[str, Any]:
    """Classify retrieval query intent and route to optimal ChromaDB collections."""
    q_low = (query or "").lower()
    cve_m = CVE_RE.search(query or "")
    mitre_m = MITRE_RE.search(query or "")

    if cve_m:
        return {
            "query_type": "cve_lookup",
            "target_collections": ["vulnerability_intelligence", "cisa_kev"],
            "cve_id": cve_m.group(0).upper(),
            "mitre_id": "",
        }
    if mitre_m:
        return {
            "query_type": "mitre_lookup",
            "target_collections": ["mitre_attack", "detection_rules", "security_policies"],
            "cve_id": "",
            "mitre_id": mitre_m.group(0).upper(),
        }
    if any(k in q_low for k in ["sigma", "detection rule", "siem", "logsource"]):
        return {
            "query_type": "detection_rule",
            "target_collections": ["detection_rules", "mitre_attack"],
            "cve_id": "",
            "mitre_id": "",
        }
    if any(k in q_low for k in ["historical", "past incident", "previous incident"]):
        return {
            "query_type": "historical_incident",
            "target_collections": ["historical_incidents", "security_policies", "mitre_attack"],
            "cve_id": "",
            "mitre_id": "",
        }
    if any(k in q_low for k in ["nist", "owasp", "mitigation", "remediation", "defensive", "policy", "failed login", "brute"]):
        return {
            "query_type": "defensive_guidance",
            "target_collections": ["security_policies", "mitre_attack", "historical_incidents", "detection_rules"],
            "cve_id": "",
            "mitre_id": "",
        }
    return {
        "query_type": "general_security",
        "target_collections": COLLECTIONS,
        "cve_id": "",
        "mitre_id": "",
    }


def reformulate_query(base_query: str, attempt: int, incident_kind: str = "") -> str:
    """Reformulate query on insufficient evidence without fabricating claims."""
    clean = re.sub(r"[^a-zA-Z0-9\s\-_.]", " ", base_query).strip()
    if attempt == 1:
        return f"{incident_kind} {clean} MITRE ATT&CK mitigation defensive controls".strip()
    if attempt == 2:
        return f"{clean} NIST cybersecurity framework OWASP incident response".strip()
    return f"cybersecurity defensive analysis {incident_kind or clean}".strip()


def validate_evidence_citations(hits: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Filter out any hit lacking a real source URL or document ID to prevent fabricated citations."""
    return [h for h in hits if h.get("document_id") and h.get("source_url")]


def run_knowledge_retrieval_agent(state: Dict[str, Any]) -> Dict[str, Any]:
    kind = state.get("incident_kind") or "security event"
    log_analysis = state.get("log_analysis", {})
    patterns = " ".join(log_analysis.get("patterns", []))
    attempt = int(state.get("retrieval_attempt", 0))
    custom_query = state.get("follow_up_query", "").strip()

    base_query = custom_query or f"{kind} {patterns} mitigations response guidance".strip()
    if attempt > 0 and not custom_query:
        base_query = reformulate_query(base_query, attempt, kind)

    routing = classify_query_and_route(base_query)
    # On retry attempts, broaden search across all collections with lower threshold
    target_cols = COLLECTIONS if attempt > 0 else routing["target_collections"]
    thresh = 0.15 if attempt > 0 else 0.22
    top_k = int(os.getenv("RAG_TOP_K", "5"))

    out = search_security_knowledge(
        query=base_query,
        collections=target_cols,
        top_k=top_k,
        similarity_threshold=thresh,
        mode="hybrid",
    )

    valid_hits = validate_evidence_citations([r.model_dump() for r in out.results])
    existing_kb: List[Dict[str, Any]] = list(state.get("knowledge_evidence", []))
    seen_ids = {item.get("document_id") for item in existing_kb}
    for hit in valid_hits:
        if hit.get("document_id") not in seen_ids:
            existing_kb.append(hit)
            seen_ids.add(hit.get("document_id"))

    # Relevance assessment: require >= 2 cited hits or >= 1 high-relevance hit (>= 0.45)
    high_rel = any(float(h.get("retrieval_score", 0.0)) >= 0.45 for h in existing_kb)
    evidence_sufficient = len(existing_kb) >= 2 or high_rel

    trace = list(state.get("trace", []))
    if not existing_kb:
        trace.append(
            f"Knowledge Retrieval Agent (attempt={attempt + 1}, type={routing['query_type']}): "
            "insufficient knowledge matched threshold; abstaining from fabricated claims."
        )
    else:
        trace.append(
            f"Knowledge Retrieval Agent (attempt={attempt + 1}, type={routing['query_type']}, mode=hybrid): "
            f"retrieved {len(existing_kb)} cited documents (sufficient={evidence_sufficient}, latency={out.retrieval_latency_ms}ms)."
        )

    return {
        "query_classification": routing,
        "knowledge_evidence": existing_kb,
        "evidence_sufficient": evidence_sufficient,
        "insufficient_knowledge": len(existing_kb) == 0,
        "retrieval_attempt": attempt + 1,
        "follow_up_query": "",
        "trace": trace,
    }
