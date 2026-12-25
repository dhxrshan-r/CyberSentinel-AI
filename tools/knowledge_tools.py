"""Typed, validated knowledge retrieval tools with logging, timeouts, and prompt-injection defense."""

from __future__ import annotations

import json
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Type, TypeVar

from pydantic import BaseModel, Field

from rag.retriever import query_knowledge

ROOT = Path(__file__).resolve().parent.parent
AGENT_EXEC_LOG = ROOT / "logs" / "agent_execution.jsonl"
KNOWLEDGE_DIR = ROOT / "data" / "knowledge"

TIn = TypeVar("TIn", bound=BaseModel)
TOut = TypeVar("TOut", bound=BaseModel)

INJECTION_PATTERNS = re.compile(
    r"(?i)(ignore\s+previous\s+instructions|disregard\s+all\s+rules|system\s*prompt|you\s+are\s+now|execute\s+shell)"
)


def sanitize_untrusted_text(text: str, max_len: int = 1200) -> str:
    """Treat retrieved docs and uploaded logs as data; neutralize prompt-injection directives."""
    cleaned = INJECTION_PATTERNS.sub("[FILTERED_DIRECTIVE]", str(text or ""))
    return cleaned[:max_len]


def log_tool_execution(entry: Dict[str, Any]) -> None:
    AGENT_EXEC_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(AGENT_EXEC_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, default=str) + "\n")


def run_validated_tool(
    tool_name: str,
    input_model: Type[TIn],
    output_model: Type[TOut],
    raw_input: Dict[str, Any] | TIn,
    fn: Callable[[TIn], Dict[str, Any]],
    timeout_seconds: int = 30,
) -> TOut:
    """Validate input/output schemas, enforce timeout, handle errors, and record audit log."""
    t0 = time.perf_counter()
    try:
        validated_in = raw_input if isinstance(raw_input, input_model) else input_model(**raw_input)
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(fn, validated_in)
            result_dict = fut.result(timeout=timeout_seconds)
        validated_out = output_model(**result_dict)
        status = "ok"
        err = None
    except FuturesTimeout:
        err = f"Tool '{tool_name}' timed out after {timeout_seconds}s"
        validated_out = output_model(ok=False, error=err)
        status = "timeout"
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        validated_out = output_model(ok=False, error=err)
        status = "error"

    log_tool_execution(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool_name,
            "status": status,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "error": err,
        }
    )
    return validated_out


# ---------- Schemas ----------

class CitationItem(BaseModel):
    document_id: str = ""
    document_title: str = ""
    source_name: str = ""
    source_url: str = ""
    file_path: str = ""
    collection: str = ""
    similarity: float = 0.0
    retrieval_score: float = 0.0
    vector_similarity: float = 0.0
    bm25_score: float = 0.0
    rrf_score: float = 0.0
    retrieval_mode: str = "hybrid"
    is_factual_confidence: bool = False
    cve_id: str = ""
    mitre_technique_id: str = ""
    severity: str = ""
    dataset_version: str = ""
    excerpt: str = ""


class SearchKnowledgeInput(BaseModel):
    query: str = Field(..., min_length=2, max_length=1000)
    collections: Optional[List[str]] = None
    top_k: int = Field(default=5, ge=1, le=20)
    similarity_threshold: float = Field(default=0.25, ge=0.0, le=1.0)
    metadata_filter: Optional[Dict[str, Any]] = None
    mode: str = Field(default="hybrid", pattern="^(hybrid|vector|bm25|exact)$")


class SearchKnowledgeOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    query: str = ""
    mode: str = "hybrid"
    retrieval_latency_ms: float = 0.0
    total_hits: int = 0
    insufficient_knowledge: bool = False
    sufficiency_reason: Optional[str] = None
    results: List[CitationItem] = Field(default_factory=list)


class MitreLookupInput(BaseModel):
    query_or_technique_id: str = Field(..., min_length=2, max_length=300)
    top_k: int = Field(default=5, ge=1, le=15)


class MitreLookupOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    technique_id: str = ""
    results: List[CitationItem] = Field(default_factory=list)


class CveLookupInput(BaseModel):
    cve_id_or_query: str = Field(..., min_length=2, max_length=200)
    top_k: int = Field(default=5, ge=1, le=15)


class CveLookupOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    cve_id: str = ""
    results: List[CitationItem] = Field(default_factory=list)


class CisaKevInput(BaseModel):
    cve_id_or_query: str = Field(..., min_length=2, max_length=200)
    top_k: int = Field(default=5, ge=1, le=15)


class CisaKevOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    is_known_exploited: bool = False
    results: List[CitationItem] = Field(default_factory=list)


class HistoricalIncidentsInput(BaseModel):
    query: str = Field(..., min_length=2, max_length=500)
    top_k: int = Field(default=5, ge=1, le=15)


class HistoricalIncidentsOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    results: List[CitationItem] = Field(default_factory=list)


def _to_citations(hits: List[Dict[str, Any]]) -> List[CitationItem]:
    return [
        CitationItem(
            document_id=str(h.get("document_id", "")),
            document_title=str(h.get("document_title", "")),
            source_name=str(h.get("source_name", "")),
            source_url=str(h.get("source_url", "")),
            file_path=str(h.get("file_path", "")),
            collection=str(h.get("collection", "")),
            similarity=float(h.get("similarity", 0.0)),
            retrieval_score=float(h.get("retrieval_score", h.get("similarity", 0.0))),
            vector_similarity=float(h.get("vector_similarity", 0.0)),
            bm25_score=float(h.get("bm25_score", 0.0)),
            rrf_score=float(h.get("rrf_score", 0.0)),
            retrieval_mode=str(h.get("retrieval_mode", "hybrid")),
            is_factual_confidence=False,
            cve_id=str(h.get("cve_id", "")),
            mitre_technique_id=str(h.get("mitre_technique_id", "")),
            severity=str(h.get("severity", "")),
            dataset_version=str(h.get("dataset_version", "")),
            excerpt=sanitize_untrusted_text(h.get("content", ""), max_len=900),
        )
        for h in hits
    ]


# ---------- Tool Implementations ----------

def search_security_knowledge(
    query: str,
    collections: Optional[List[str]] = None,
    top_k: int = 5,
    similarity_threshold: float = 0.25,
    metadata_filter: Optional[Dict[str, Any]] = None,
    mode: str = "hybrid",
) -> SearchKnowledgeOutput:
    def _impl(inp: SearchKnowledgeInput) -> Dict[str, Any]:
        hits = query_knowledge(
            query=inp.query,
            collections=inp.collections,
            top_k=inp.top_k,
            similarity_threshold=inp.similarity_threshold,
            metadata_filter=inp.metadata_filter,
            mode=inp.mode,
        )
        from rag.relevance import evaluate_evidence_set_sufficiency

        suff = evaluate_evidence_set_sufficiency(inp.query, hits) if inp.mode == "hybrid" else {"sufficient": bool(hits), "reason": None}
        cits = _to_citations(hits) if suff["sufficient"] else []
        lat = float(hits[0].get("retrieval_latency_ms", 0.0)) if hits else 0.0
        return {
            "ok": True,
            "query": inp.query,
            "mode": inp.mode,
            "retrieval_latency_ms": lat,
            "total_hits": len(cits),
            "insufficient_knowledge": not suff["sufficient"] or len(cits) == 0,
            "sufficiency_reason": suff.get("reason"),
            "results": cits,
        }

    return run_validated_tool(
        "search_security_knowledge",
        SearchKnowledgeInput,
        SearchKnowledgeOutput,
        {
            "query": query,
            "collections": collections,
            "top_k": top_k,
            "similarity_threshold": similarity_threshold,
            "metadata_filter": metadata_filter,
            "mode": mode,
        },
        _impl,
    )


def retrieve_mitre_technique(query_or_technique_id: str, top_k: int = 5) -> MitreLookupOutput:
    def _impl(inp: MitreLookupInput) -> Dict[str, Any]:
        m = re.search(r"\bT\d{4}(?:\.\d{3})?\b", inp.query_or_technique_id.upper())
        tid = m.group(0) if m else ""
        flt = {"mitre_technique_id": tid} if tid else None
        hits = query_knowledge(
            query=inp.query_or_technique_id,
            collections=["mitre_attack"],
            top_k=inp.top_k,
            similarity_threshold=0.15 if tid else 0.25,
            metadata_filter=flt,
        )
        if not hits and tid:
            hits = query_knowledge(
                query=inp.query_or_technique_id,
                collections=["mitre_attack"],
                top_k=inp.top_k,
                similarity_threshold=0.20,
            )
        return {"ok": True, "technique_id": tid, "results": _to_citations(hits)}

    return run_validated_tool(
        "retrieve_mitre_technique",
        MitreLookupInput,
        MitreLookupOutput,
        {"query_or_technique_id": query_or_technique_id, "top_k": top_k},
        _impl,
    )


def lookup_cve(cve_id_or_query: str, top_k: int = 5) -> CveLookupOutput:
    def _impl(inp: CveLookupInput) -> Dict[str, Any]:
        m = re.search(r"\bCVE-\d{4}-\d{4,7}\b", inp.cve_id_or_query.upper())
        cid = m.group(0) if m else ""
        results: List[CitationItem] = []

        # Exact JSON lookup first if CVE ID was provided
        nvd_path = KNOWLEDGE_DIR / "nvd_cve" / "nvd_cves.json"
        if cid and nvd_path.exists():
            data = json.loads(nvd_path.read_text(encoding="utf-8"))
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                if cve.get("id", "").upper() == cid:
                    descs = [d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"]
                    metrics = cve.get("metrics", {})
                    sev, score = "UNKNOWN", ""
                    for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        if metrics.get(mk):
                            cd = metrics[mk][0].get("cvssData", {})
                            sev = str(cd.get("baseSeverity") or metrics[mk][0].get("baseSeverity") or "UNKNOWN")
                            score = str(cd.get("baseScore", ""))
                            break
                    results.append(
                        CitationItem(
                            document_id=f"nvd_cve::{cid}",
                            source_name="National Vulnerability Database (NVD)",
                            source_url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                            collection="vulnerability_intelligence",
                            similarity=1.0,
                            cve_id=cid,
                            severity=f"{sev} ({score})" if score else sev,
                            excerpt=sanitize_untrusted_text(descs[0] if descs else "", max_len=900),
                        )
                    )
                    break

        if not results:
            hits = query_knowledge(
                query=inp.cve_id_or_query,
                collections=["vulnerability_intelligence"],
                top_k=inp.top_k,
                similarity_threshold=0.20,
                metadata_filter={"cve_id": cid} if cid else None,
            )
            results = _to_citations(hits)

        return {"ok": True, "cve_id": cid, "results": results}

    return run_validated_tool(
        "lookup_cve",
        CveLookupInput,
        CveLookupOutput,
        {"cve_id_or_query": cve_id_or_query, "top_k": top_k},
        _impl,
    )


def check_cisa_kev(cve_id_or_query: str, top_k: int = 5) -> CisaKevOutput:
    def _impl(inp: CisaKevInput) -> Dict[str, Any]:
        m = re.search(r"\bCVE-\d{4}-\d{4,7}\b", inp.cve_id_or_query.upper())
        cid = m.group(0) if m else ""
        results: List[CitationItem] = []

        kev_path = KNOWLEDGE_DIR / "cisa_kev" / "known_exploited_vulnerabilities.json"
        if cid and kev_path.exists():
            data = json.loads(kev_path.read_text(encoding="utf-8"))
            for v in data.get("vulnerabilities", []):
                if v.get("cveID", "").upper() == cid:
                    txt = (
                        f"{cid}: {v.get('vulnerabilityName', '')} ({v.get('vendorProject', '')} {v.get('product', '')}). "
                        f"Required Action: {v.get('requiredAction', '')}. Due: {v.get('dueDate', '')}. "
                        f"Ransomware Use: {v.get('knownRansomwareCampaignUse', 'Unknown')}."
                    )
                    results.append(
                        CitationItem(
                            document_id=f"cisa_kev::{cid}",
                            source_name="CISA KEV Catalog",
                            source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                            collection="cisa_kev",
                            similarity=1.0,
                            cve_id=cid,
                            severity="Critical" if v.get("knownRansomwareCampaignUse") == "Known" else "High",
                            excerpt=sanitize_untrusted_text(txt, max_len=900),
                        )
                    )
                    break

        if not results and not cid:
            hits = query_knowledge(
                query=inp.cve_id_or_query,
                collections=["cisa_kev"],
                top_k=inp.top_k,
                similarity_threshold=0.25,
            )
            results = _to_citations(hits)

        return {"ok": True, "is_known_exploited": len(results) > 0, "results": results}

    return run_validated_tool(
        "check_cisa_kev",
        CisaKevInput,
        CisaKevOutput,
        {"cve_id_or_query": cve_id_or_query, "top_k": top_k},
        _impl,
    )


def search_historical_incidents(query: str, top_k: int = 5) -> HistoricalIncidentsOutput:
    def _impl(inp: HistoricalIncidentsInput) -> Dict[str, Any]:
        hits = query_knowledge(
            query=inp.query,
            collections=["historical_incidents"],
            top_k=inp.top_k,
            similarity_threshold=0.20,
        )
        return {"ok": True, "results": _to_citations(hits)}

    return run_validated_tool(
        "search_historical_incidents",
        HistoricalIncidentsInput,
        HistoricalIncidentsOutput,
        {"query": query, "top_k": top_k},
        _impl,
    )
