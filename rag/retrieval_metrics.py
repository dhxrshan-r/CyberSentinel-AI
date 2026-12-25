"""Subphase 7.4: Retrieval quality & latency evaluation helper across cold, warm, and regression sets."""

from __future__ import annotations

import statistics
import time
from typing import Any, Callable, Dict, List


def evaluate_query_set(
    queries: List[Dict[str, Any]],
    retrieve_fn: Callable[[str], List[Dict[str, Any]]],
    top_k: int = 5,
) -> Dict[str, Any]:
    """Compute Precision@K, Recall@K, MRR, citation correctness, insufficient-evidence rate & latency."""
    latencies: List[float] = []
    prec_list: List[float] = []
    rec_list: List[float] = []
    rr_list: List[float] = []
    citation_ok_list: List[float] = []
    oov_handled = 0
    oov_total = 0
    per_query: List[Dict[str, Any]] = []

    for item in queries:
        q = item["query"]
        t0 = time.perf_counter()
        hits = retrieve_fn(q) or []
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        latencies.append(lat_ms)

        is_oov = bool(item.get("insufficient_expected", False))
        if is_oov:
            oov_total += 1
            handled = len(hits) == 0
            if handled:
                oov_handled += 1
            per_query.append({"id": item["id"], "category": "insufficient_evidence", "hits": len(hits), "handled": handled, "latency_ms": lat_ms})
            continue

        expected_ids = set(item.get("expected_ids", []))
        expected_prefixes = tuple(item.get("expected_prefixes", []))
        top_hits = hits[:top_k]

        rel_count = 0
        first_rr = 0.0
        cit_ok = True
        for rank, h in enumerate(top_hits, start=1):
            did = str(h.get("document_id", ""))
            if not did or not h.get("source_url"):
                cit_ok = False
            matched = (did in expected_ids) or (expected_prefixes and did.startswith(expected_prefixes))
            if matched:
                rel_count += 1
                if first_rr == 0.0:
                    first_rr = 1.0 / rank

        denom = max(len(expected_ids), 1)
        prec = rel_count / max(len(top_hits), 1)
        rec = min(1.0, rel_count / denom)
        prec_list.append(prec)
        rec_list.append(rec)
        rr_list.append(first_rr)
        citation_ok_list.append(1.0 if (top_hits and cit_ok) else 0.0)
        per_query.append({
            "id": item["id"],
            "category": item.get("category", "general"),
            "hits": len(top_hits),
            "relevant_hits": rel_count,
            "precision_at_k": round(prec, 4),
            "recall_at_k": round(rec, 4),
            "reciprocal_rank": round(first_rr, 4),
            "latency_ms": lat_ms,
        })

    ordered_lat = sorted(latencies) if latencies else [0.0]
    p95_idx = min(len(ordered_lat) - 1, int(round(0.95 * (len(ordered_lat) - 1))))
    return {
        "total_queries": len(queries),
        "answerable_queries": len(prec_list),
        "insufficient_evidence_queries": oov_total,
        "precision_at_k": round(statistics.mean(prec_list), 4) if prec_list else 0.0,
        "recall_at_k": round(statistics.mean(rec_list), 4) if rec_list else 0.0,
        "mrr": round(statistics.mean(rr_list), 4) if rr_list else 0.0,
        "citation_correctness": round(statistics.mean(citation_ok_list), 4) if citation_ok_list else 0.0,
        "insufficient_evidence_handling": round(oov_handled / oov_total, 4) if oov_total > 0 else 1.0,
        "mean_latency_ms": round(statistics.mean(ordered_lat), 2),
        "p95_latency_ms": round(ordered_lat[p95_idx], 2),
        "per_query": per_query,
    }
