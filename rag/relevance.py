"""Task 11: Query-intent classification, keyword sufficiency gating, and RAG evidence validation."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
MITRE_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
MITRE_MIT_RE = re.compile(r"\bM\d{4}\b", re.I)
TOKEN_RE = re.compile(r"[a-z0-9_.-]+")

STOPWORDS: Set[str] = {
    "what", "where", "when", "which", "who", "whom", "whose", "why", "how",
    "this", "that", "these", "those", "with", "from", "into", "about", "after",
    "before", "during", "using", "based", "retrieve", "check", "describe", "explain",
    "identify", "show", "give", "find", "list", "tell", "relevant", "details",
    "information", "record", "guidance", "mitigation", "mitigations", "security",
    "vulnerability", "attack", "technique", "specification", "proprietary",
}


def classify_query_intent(query: str) -> Dict[str, Any]:
    q = (query or "").strip()
    cve_m = CVE_RE.search(q)
    tech_m = MITRE_TECH_RE.search(q)
    mit_m = MITRE_MIT_RE.search(q)

    if cve_m:
        intent = "exact_cve"
    elif tech_m:
        intent = "exact_mitre_technique"
    elif mit_m:
        intent = "exact_mitre_mitigation"
    elif any(k in q.lower() for k in ("historical", "past incident", "previous incident")):
        intent = "historical_incident"
    elif any(k in q.lower() for k in ("owasp", "nist", "policy", "sigma", "rule", "remediation", "defense", "lockout", "mfa")):
        intent = "defensive_guidance"
    else:
        intent = "general_cybersecurity"

    raw_tokens = [t for t in TOKEN_RE.findall(q.lower()) if len(t) >= 3 and t not in STOPWORDS]
    distinct_terms = sorted(set(raw_tokens))
    return {
        "intent": intent,
        "requested_cve": cve_m.group(0).upper() if cve_m else "",
        "requested_mitre": tech_m.group(0).upper() if tech_m else (mit_m.group(0).upper() if mit_m else ""),
        "key_terms": distinct_terms,
    }


def assess_hit_relevance(
    query_info: Dict[str, Any],
    doc_title: str,
    doc_content: str,
    meta: Dict[str, Any],
    vector_sim: float,
    exact_match: bool,
) -> Dict[str, Any]:
    """Check whether a retrieved hit genuinely answers the query vs spurious generic word overlap."""
    key_terms: List[str] = query_info.get("key_terms", [])
    doc_tokens = set(TOKEN_RE.findall(f"{doc_title} {doc_content}".lower()))

    if key_terms:
        matched_terms = [t for t in key_terms if t in doc_tokens]
        kw_coverage = len(matched_terms) / len(key_terms)
    else:
        matched_terms = []
        kw_coverage = 0.0

    # Specific identifier requests MUST match exact identifier
    if (query_info.get("requested_cve") or query_info.get("requested_mitre")) and not exact_match:
        return {
            "relevant": False,
            "keyword_coverage": round(kw_coverage, 4),
            "matched_terms": matched_terms,
            "rejection_reason": "Exact requested CVE/MITRE identifier not found.",
        }

    # For natural-language queries without exact IDs, reject weak semantic hits lacking substantive term overlap
    if not exact_match:
        if vector_sim < 0.30:
            return {
                "relevant": False,
                "keyword_coverage": round(kw_coverage, 4),
                "matched_terms": matched_terms,
                "rejection_reason": f"Semantic similarity below floor ({vector_sim:.3f} < 0.30).",
            }
        # Require substantive query term overlap when vector similarity is moderate (< 0.62)
        if vector_sim < 0.62 and len(key_terms) >= 3 and kw_coverage < 0.34:
            return {
                "relevant": False,
                "keyword_coverage": round(kw_coverage, 4),
                "matched_terms": matched_terms,
                "rejection_reason": f"Insufficient domain keyword coverage ({kw_coverage:.2f} < 0.34) for moderate similarity ({vector_sim:.3f}).",
            }

    return {
        "relevant": True,
        "keyword_coverage": round(kw_coverage, 4),
        "matched_terms": matched_terms,
        "rejection_reason": None,
    }


def evaluate_evidence_set_sufficiency(query: str, hits: List[Dict[str, Any]], min_score: float = 0.45) -> Dict[str, Any]:
    """Cross-hit sufficiency gate used by retrieval tools and agents before citing evidence."""
    q_info = classify_query_intent(query)
    if not hits:
        return {"sufficient": False, "intent": q_info["intent"], "reason": "No matching records above relevance gate."}

    top_score = max(float(h.get("retrieval_score", 0.0)) for h in hits)
    best_kw = max(float(h.get("keyword_coverage", 0.0)) for h in hits)
    if (q_info["requested_cve"] or q_info["requested_mitre"]) and not any(h.get("exact_match") for h in hits):
        return {"sufficient": False, "intent": q_info["intent"], "reason": "Requested exact identifier absent in indexed collections."}
    if top_score < min_score:
        return {"sufficient": False, "intent": q_info["intent"], "reason": f"Top retrieval score ({top_score:.3f}) below sufficiency threshold ({min_score})."}
    if len(q_info["key_terms"]) >= 3 and best_kw < 0.34 and top_score < 0.72:
        return {"sufficient": False, "intent": q_info["intent"], "reason": f"Low term coverage ({best_kw:.2f}); evidence likely off-topic."}

    sources = sorted({str(h.get("collection", "")) for h in hits})
    return {
        "sufficient": True,
        "intent": q_info["intent"],
        "cross_source_count": len(sources),
        "collections": sources,
        "reason": "Retrieved hits satisfy intent, score, and keyword relevance checks.",
    }
