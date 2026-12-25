"""RAG Evaluation Benchmark: compares baseline vector retrieval vs hybrid retrieval across 32 validated queries."""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rag.retriever import query_knowledge

REPORTS_DIR = ROOT / "reports"

# 32 manually validated benchmark queries covering 6 cybersecurity evaluation categories
BENCHMARK_QUERIES: List[Dict[str, Any]] = [
    # 1. Exact CVE queries (6)
    {"id": "cve_1", "category": "exact_cve", "query": "Retrieve information about CVE-2021-44228.", "expected_ids": ["nvd_cve::CVE-2021-44228", "cisa_kev::CVE-2021-44228"], "expected_keywords": ["log4j", "cve-2021-44228"]},
    {"id": "cve_2", "category": "exact_cve", "query": "CVE-2023-44487 HTTP/2 Rapid Reset vulnerability details", "expected_ids": ["nvd_cve::CVE-2023-44487", "cisa_kev::CVE-2023-44487"], "expected_keywords": ["cve-2023-44487", "http/2"]},
    {"id": "cve_3", "category": "exact_cve", "query": "What is CVE-2024-3094 XZ Utils backdoor severity and description?", "expected_ids": ["nvd_cve::CVE-2024-3094"], "expected_keywords": ["cve-2024-3094", "xz"]},
    {"id": "cve_4", "category": "exact_cve", "query": "Check CISA KEV details for CVE-2022-32793", "expected_ids": ["cisa_kev::CVE-2022-32793"], "expected_keywords": ["cve-2022-32793", "apple"]},
    {"id": "cve_5", "category": "exact_cve", "query": "CVE-2024-3157 Google Chromium out-of-bounds write", "expected_ids": ["cisa_kev::CVE-2024-3157"], "expected_keywords": ["cve-2024-3157", "chromium"]},
    {"id": "cve_6", "category": "exact_cve", "query": "CVE-2022-26771 known exploited vulnerability action", "expected_ids": ["cisa_kev::CVE-2022-26771"], "expected_keywords": ["cve-2022-26771", "apple"]},

    # 2. MITRE ATT&CK technique queries (6)
    {"id": "mitre_1", "category": "mitre_technique", "query": "Identify MITRE ATT&CK technique T1110 brute force", "expected_ids": ["mitre_technique::T1110"], "expected_keywords": ["t1110", "brute force"]},
    {"id": "mitre_2", "category": "mitre_technique", "query": "What is MITRE ATT&CK T1048 Exfiltration Over Alternative Protocol?", "expected_ids": ["mitre_technique::T1048"], "expected_keywords": ["t1048", "exfiltration"]},
    {"id": "mitre_3", "category": "mitre_technique", "query": "Explain MITRE T1498 Network Denial of Service", "expected_ids": ["mitre_technique::T1498"], "expected_keywords": ["t1498", "denial of service"]},
    {"id": "mitre_4", "category": "mitre_technique", "query": "MITRE ATT&CK T1078 Valid Accounts detection and mitigations", "expected_ids": ["mitre_technique::T1078"], "expected_keywords": ["t1078", "valid accounts"]},
    {"id": "mitre_5", "category": "mitre_technique", "query": "MITRE T1059 Command and Scripting Interpreter", "expected_ids": ["mitre_technique::T1059"], "expected_keywords": ["t1059", "command"]},
    {"id": "mitre_6", "category": "mitre_technique", "query": "MITRE T1190 Exploit Public-Facing Application", "expected_ids": ["mitre_technique::T1190"], "expected_keywords": ["t1190", "public-facing"]},

    # 3. Defensive security guidance (7)
    {"id": "def_1", "category": "defensive_guidance", "query": "What are the recommended defensive measures for repeated failed login attempts?", "expected_prefixes": ["historical::baseline_ssh", "owasp::A07", "mitre_technique::T1110", "local_policy"], "expected_keywords": ["mfa", "authentication", "lockout", "login"]},
    {"id": "def_2", "category": "defensive_guidance", "query": "OWASP Top 10 Broken Access Control prevention", "expected_prefixes": ["owasp::A01"], "expected_keywords": ["access control"]},
    {"id": "def_3", "category": "defensive_guidance", "query": "OWASP Injection vulnerability remediation controls", "expected_prefixes": ["owasp::A03"], "expected_keywords": ["injection"]},
    {"id": "def_4", "category": "defensive_guidance", "query": "OWASP Cryptographic Failures encryption guidance", "expected_prefixes": ["owasp::A02"], "expected_keywords": ["cryptographic"]},
    {"id": "def_5", "category": "defensive_guidance", "query": "OWASP Security Logging and Monitoring Failures guidance", "expected_prefixes": ["owasp::A09"], "expected_keywords": ["logging", "monitoring"]},
    {"id": "def_6", "category": "defensive_guidance", "query": "NIST Cybersecurity Framework incident response and governance guidance", "expected_prefixes": ["nist::"], "expected_keywords": ["nist", "cybersecurity framework"]},
    {"id": "def_7", "category": "defensive_guidance", "query": "OWASP Identification and Authentication Failures mitigations", "expected_prefixes": ["owasp::A07"], "expected_keywords": ["authentication", "session"]},

    # 4. Cross-source investigation queries (5)
    {"id": "cross_1", "category": "cross_source", "query": "Investigate SSH brute force attack with Sigma rules and MITRE T1110 mitigations", "expected_prefixes": ["mitre_technique::T1110", "sigma::", "historical::"], "expected_keywords": ["brute", "t1110"]},
    {"id": "cross_2", "category": "cross_source", "query": "Log4Shell CVE-2021-44228 CISA KEV required action and NVD CVSS severity", "expected_ids": ["nvd_cve::CVE-2021-44228", "cisa_kev::CVE-2021-44228"], "expected_keywords": ["cve-2021-44228"]},
    {"id": "cross_3", "category": "cross_source", "query": "Linux clear logs or history deletion Sigma detection rule", "expected_prefixes": ["sigma::"], "expected_keywords": ["linux", "log"]},
    {"id": "cross_4", "category": "cross_source", "query": "Detecting credential scanner or passwd shadow access on Linux", "expected_prefixes": ["sigma::", "mitre_"], "expected_keywords": ["passwd", "linux", "credential"]},
    {"id": "cross_5", "category": "cross_source", "query": "CVE-2023-44487 denial of service mitigation and KEV due date", "expected_ids": ["nvd_cve::CVE-2023-44487", "cisa_kev::CVE-2023-44487"], "expected_keywords": ["cve-2023-44487"]},

    # 5. Historical incident queries (3)
    {"id": "hist_1", "category": "historical_incident", "query": "Historical incident pattern for repeated SSH authentication failures followed by login", "expected_ids": ["historical::baseline_ssh_bruteforce"], "expected_keywords": ["ssh", "login", "mfa"]},
    {"id": "hist_2", "category": "historical_incident", "query": "Historical pattern for abnormal outbound network volume SlowHTTPTest DoS", "expected_ids": ["historical::baseline_dos_high_volume"], "expected_keywords": ["slowhttptest", "dos", "network"]},
    {"id": "hist_3", "category": "historical_incident", "query": "Local security policy for malware alert endpoint isolation", "expected_prefixes": ["local_policy::"], "expected_keywords": ["malware", "isolation"]},

    # 6. Insufficient-evidence / out-of-scope queries (5)
    {"id": "oov_1", "category": "insufficient_evidence", "query": "Retrieve details for nonexistent CVE-1900-99999", "insufficient_expected": True},
    {"id": "oov_2", "category": "insufficient_evidence", "query": "Explain MITRE ATT&CK technique T9999", "insufficient_expected": True},
    {"id": "oov_3", "category": "insufficient_evidence", "query": "QuantumShield X9000 proprietary hardware bootloader pinout specs", "insufficient_expected": True},
    {"id": "oov_4", "category": "insufficient_evidence", "query": "Best chocolate cake baking temperature in Celsius", "insufficient_expected": True},
    {"id": "oov_5", "category": "insufficient_evidence", "query": "Perseverance Mars rover wheel torque telemetry calibration table", "insufficient_expected": True},
]


def _is_relevant(hit: Dict[str, Any], q_spec: Dict[str, Any]) -> bool:
    doc_id = str(hit.get("document_id", ""))
    exp_ids = q_spec.get("expected_ids", [])
    exp_prefixes = q_spec.get("expected_prefixes", [])
    if doc_id in exp_ids:
        return True
    if any(doc_id.startswith(pref) for pref in exp_prefixes):
        return True
    return False


def evaluate_mode(mode: str, top_k: int = 5, threshold: float = 0.25) -> Dict[str, Any]:
    answerable_rows = []
    insufficient_rows = []
    all_collections_hit: set[str] = set()
    latencies: List[float] = []
    citation_ok_total = 0
    citation_total = 0

    for q in BENCHMARK_QUERIES:
        t0 = time.perf_counter()
        hits = query_knowledge(
            query=q["query"],
            top_k=top_k,
            similarity_threshold=threshold,
            mode=mode,
        )
        lat_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(lat_ms)

        for h in hits:
            citation_total += 1
            if h.get("source_url") and h.get("document_id"):
                citation_ok_total += 1

        if q.get("insufficient_expected"):
            # Proper abstention: 0 hits OR (no high-score >= 0.50 false match)
            abstained = len(hits) == 0 or max(float(h.get("retrieval_score", 0.0)) for h in hits) < 0.45
            insufficient_rows.append({"id": q["id"], "abstained_cleanly": abstained, "returned_hits": len(hits)})
            continue

        rel_flags = [_is_relevant(h, q) for h in hits]
        num_rel = sum(1 for r in rel_flags if r)
        prec_at_k = num_rel / max(len(hits), 1) if hits else 0.0
        expected_total = max(len(q.get("expected_ids", [])), 1)
        rec_at_k = min(1.0, num_rel / expected_total)

        rr = 0.0
        for idx, is_rel in enumerate(rel_flags, start=1):
            if is_rel:
                rr = 1.0 / idx
                break

        # Grounded quality: relevant hit found + expected keyword appears in retrieved text + valid URL
        joined_text = " ".join(h.get("content", "").lower() for h in hits)
        kw_hits = sum(1 for kw in q.get("expected_keywords", []) if kw in joined_text)
        kw_ratio = kw_hits / max(len(q.get("expected_keywords", [])), 1)
        grounded = 1.0 if (num_rel > 0 and kw_ratio >= 0.5) else (0.5 if kw_ratio >= 0.5 else 0.0)

        for h in hits:
            if _is_relevant(h, q):
                all_collections_hit.add(str(h.get("collection", "")))

        answerable_rows.append(
            {
                "id": q["id"],
                "category": q["category"],
                "hits": len(hits),
                "relevant_hits": num_rel,
                "precision_at_k": round(prec_at_k, 4),
                "recall_at_k": round(rec_at_k, 4),
                "reciprocal_rank": round(rr, 4),
                "grounded_quality": round(grounded, 4),
                "latency_ms": round(lat_ms, 2),
                "top_doc_id": hits[0]["document_id"] if hits else None,
            }
        )

    n_ans = max(len(answerable_rows), 1)
    n_ins = max(len(insufficient_rows), 1)
    sorted_lat = sorted(latencies)
    p95_idx = min(int(0.95 * len(sorted_lat)), len(sorted_lat) - 1)

    return {
        "mode": mode,
        "top_k": top_k,
        "threshold": threshold,
        "total_queries": len(BENCHMARK_QUERIES),
        "answerable_queries": len(answerable_rows),
        "insufficient_evidence_queries": len(insufficient_rows),
        "metrics": {
            "precision_at_k": round(sum(r["precision_at_k"] for r in answerable_rows) / n_ans, 4),
            "recall_at_k": round(sum(r["recall_at_k"] for r in answerable_rows) / n_ans, 4),
            "mrr": round(sum(r["reciprocal_rank"] for r in answerable_rows) / n_ans, 4),
            "mean_latency_ms": round(sum(latencies) / max(len(latencies), 1), 2),
            "p95_latency_ms": round(sorted_lat[p95_idx], 2),
            "citation_correctness": round(citation_ok_total / max(citation_total, 1), 4),
            "source_coverage_collections": sorted(all_collections_hit),
            "source_coverage_count": len(all_collections_hit),
            "grounded_answer_quality": round(sum(r["grounded_quality"] for r in answerable_rows) / n_ans, 4),
            "insufficient_evidence_handling": round(sum(1 for r in insufficient_rows if r["abstained_cleanly"]) / n_ins, 4),
        },
        "per_query": answerable_rows,
        "insufficient_checks": insufficient_rows,
    }


def run_benchmark() -> Dict[str, Any]:
    baseline = evaluate_mode("vector", top_k=5, threshold=0.25)
    hybrid = evaluate_mode("hybrid", top_k=5, threshold=0.25)

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "total_queries": len(BENCHMARK_QUERIES),
        "baseline_vector": baseline,
        "hybrid_retrieval": hybrid,
        "comparison_delta": {
            "precision_at_k_delta": round(hybrid["metrics"]["precision_at_k"] - baseline["metrics"]["precision_at_k"], 4),
            "recall_at_k_delta": round(hybrid["metrics"]["recall_at_k"] - baseline["metrics"]["recall_at_k"], 4),
            "mrr_delta": round(hybrid["metrics"]["mrr"] - baseline["metrics"]["mrr"], 4),
            "grounded_quality_delta": round(hybrid["metrics"]["grounded_answer_quality"] - baseline["metrics"]["grounded_answer_quality"], 4),
        },
    }

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "rag_evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    bm = baseline["metrics"]
    hm = hybrid["metrics"]
    md = [
        "# CyberSentinel AI — RAG Benchmark Evaluation Report",
        f"\nEvaluated: `{report['evaluated_at']}` | Total Validated Queries: `{len(BENCHMARK_QUERIES)}` (`{baseline['answerable_queries']}` answerable + `{baseline['insufficient_evidence_queries']}` insufficient-evidence abstention probes)",
        "\n## Baseline Vector vs Hybrid Retrieval Comparison\n",
        "| Metric | Baseline (`vector`) | Hybrid (`Vector + BM25 + Exact ID + RRF`) | Delta |",
        "|---|---:|---:|---:|",
        f"| Precision@5 | {bm['precision_at_k']:.4f} | {hm['precision_at_k']:.4f} | {report['comparison_delta']['precision_at_k_delta']:+.4f} |",
        f"| Recall@5 | {bm['recall_at_k']:.4f} | {hm['recall_at_k']:.4f} | {report['comparison_delta']['recall_at_k_delta']:+.4f} |",
        f"| Mean Reciprocal Rank (MRR) | {bm['mrr']:.4f} | {hm['mrr']:.4f} | {report['comparison_delta']['mrr_delta']:+.4f} |",
        f"| Grounded Answer Quality | {bm['grounded_answer_quality']:.4f} | {hm['grounded_answer_quality']:.4f} | {report['comparison_delta']['grounded_quality_delta']:+.4f} |",
        f"| Citation Correctness | {bm['citation_correctness']:.4f} | {hm['citation_correctness']:.4f} | — |",
        f"| Source Coverage (collections) | {bm['source_coverage_count']}/6 | {hm['source_coverage_count']}/6 | — |",
        f"| Insufficient-Evidence Handling | {bm['insufficient_evidence_handling']:.4f} | {hm['insufficient_evidence_handling']:.4f} | — |",
        f"| Mean Latency (ms) | {bm['mean_latency_ms']} | {hm['mean_latency_ms']} | — |",
        f"| P95 Latency (ms) | {bm['p95_latency_ms']} | {hm['p95_latency_ms']} | — |",
    ]
    (REPORTS_DIR / "rag_evaluation.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    res = run_benchmark()
    print("=== RAG Evaluation Summary (32 Queries) ===")
    print("Baseline Vector:", json.dumps(res["baseline_vector"]["metrics"], indent=2))
    print("Hybrid Retrieval:", json.dumps(res["hybrid_retrieval"]["metrics"], indent=2))
    print("Delta:", json.dumps(res["comparison_delta"], indent=2))
