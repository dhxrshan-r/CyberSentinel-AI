"""Subphase 7.4: Benchmark Hybrid RAG latency, multi-level cache hit rates, invalidation, & quality regression."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rag.cache import RAG_CACHE
from rag.index_manager import get_index_status, notify_knowledge_updated, warm_rag_indexes
from rag.retrieval_metrics import evaluate_query_set
from rag.retriever import clear_retriever_cache, query_knowledge
from scripts.audit_generalization import UNSEEN_RAG_QUERIES
from scripts.evaluate_rag import BENCHMARK_QUERIES
from scripts.evaluate_unknown_threats import HELD_OUT_RAG_QUERIES

# New frozen Phase 7 evaluation set disjoint from the 32, 24, and 16 regression sets
PHASE7_FROZEN_QUERIES: List[Dict[str, Any]] = [
    {"id": "p7_mitre_1", "category": "mitre_technique", "query": "MITRE ATT&CK T1003 OS Credential Dumping detection and mitigation", "expected_ids": ["mitre_technique::T1003"]},
    {"id": "p7_mitre_2", "category": "mitre_technique", "query": "Explain MITRE ATT&CK T1566 Phishing initial access technique", "expected_ids": ["mitre_technique::T1566"]},
    {"id": "p7_mitre_3", "category": "mitre_technique", "query": "MITRE mitigation M1032 Multi-factor Authentication", "expected_ids": ["mitre_mitigation::M1032"]},
    {"id": "p7_cve_1", "category": "cve_lookup", "query": "Check CVE-2023-23397 Microsoft Outlook vulnerability in CISA KEV", "expected_ids": ["cisa_kev::CVE-2023-23397"]},
    {"id": "p7_cve_2", "category": "cve_lookup", "query": "CISA KEV details for CVE-2024-21762 Fortinet FortiOS", "expected_ids": ["cisa_kev::CVE-2024-21762"]},
    {"id": "p7_pol_1", "category": "security_policy", "query": "NIST Cybersecurity Framework detect respond recover functions", "expected_prefixes": ["nist::"]},
    {"id": "p7_pol_2", "category": "security_policy", "query": "OWASP A01 Broken Access Control authorization verification", "expected_prefixes": ["owasp::A01"]},
    {"id": "p7_sig_1", "category": "detection_rule", "query": "Sigma detection rule for Suspicious Systemd Service Creation on Linux", "expected_prefixes": ["sigma::"]},
    {"id": "p7_hist_1", "category": "historical_incident", "query": "Baseline incident pattern for SSH brute force and successful compromise", "expected_prefixes": ["historical::"]},
    {"id": "p7_amb_1", "category": "ambiguous", "query": "unauthorized privilege escalation defense controls", "expected_prefixes": ["mitre_", "owasp::", "nist::", "local_policy::", "sigma::"]},
    {"id": "p7_oov_1", "category": "insufficient_evidence", "query": "Retrieve details for fictitious CVE-1842-91919", "insufficient_expected": True},
    {"id": "p7_oov_2", "category": "insufficient_evidence", "query": "Describe MITRE ATT&CK technique T9753", "insufficient_expected": True},
    {"id": "p7_oov_3", "category": "insufficient_evidence", "query": "Orbital satellite telemetry thruster thermal valve calibration", "insufficient_expected": True},
    {"id": "p7_oov_4", "category": "insufficient_evidence", "query": "Proprietary Zephyr Router v9 hardware EEPROM timing diagram", "insufficient_expected": True},
]


def main() -> int:
    warm_info = warm_rag_indexes()
    RAG_CACHE.invalidate_all("full_clear")

    # 1. Cold uncached evaluation on frozen Phase 7 set
    cold_p7 = evaluate_query_set(
        PHASE7_FROZEN_QUERIES,
        lambda q: query_knowledge(q, top_k=5, mode="hybrid", use_cache=False),
        top_k=5,
    )

    # 2. First pass populating multi-level cache + second warm pass measuring cache hits
    RAG_CACHE.invalidate_all("full_clear")
    _ = evaluate_query_set(
        PHASE7_FROZEN_QUERIES,
        lambda q: query_knowledge(q, top_k=5, mode="hybrid", use_cache=True),
        top_k=5,
    )
    stats_after_fill = RAG_CACHE.stats()

    warm_p7 = evaluate_query_set(
        PHASE7_FROZEN_QUERIES,
        lambda q: query_knowledge(q, top_k=5, mode="hybrid", use_cache=True),
        top_k=5,
    )
    stats_after_warm = RAG_CACHE.stats()

    # 3. Verify cache invalidation on simulated KB update
    ver_before = RAG_CACHE.kb_version
    ver_after = notify_knowledge_updated("sync_test")
    invalidation_ok = (ver_after > ver_before) and (RAG_CACHE.stats()["levels"]["hybrid_results"]["entries"] == 0)

    # 4. Run historical benchmarks strictly labeled as Regression Sets (cold uncached)
    clear_retriever_cache()
    reg_32 = evaluate_query_set(BENCHMARK_QUERIES, lambda q: query_knowledge(q, top_k=5, mode="hybrid", use_cache=False), top_k=5)
    reg_24 = evaluate_query_set(UNSEEN_RAG_QUERIES, lambda q: query_knowledge(q, top_k=5, mode="hybrid", use_cache=False), top_k=5)
    reg_16 = evaluate_query_set(HELD_OUT_RAG_QUERIES, lambda q: query_knowledge(q, top_k=5, mode="hybrid", use_cache=False), top_k=5)

    out_dir = ROOT / "reports" / "phase7"
    out_dir.mkdir(parents=True, exist_ok=True)

    perf_report = {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "chromadb_status": warm_info,
        "frozen_phase7_set_cold_uncached": {k: v for k, v in cold_p7.items() if k != "per_query"},
        "frozen_phase7_set_warm_cached": {k: v for k, v in warm_p7.items() if k != "per_query"},
        "index_status": get_index_status(),
    }
    cache_report = {
        "measured_at": perf_report["measured_at"],
        "cache_stats_after_fill": stats_after_fill,
        "cache_stats_after_warm_pass": stats_after_warm,
        "invalidation_verified": invalidation_ok,
        "kb_version_before": ver_before,
        "kb_version_after": ver_after,
    }
    reg_report = {
        "measured_at": perf_report["measured_at"],
        "note": "Historical query sets evaluated purely as regression suites (uncached cold retrieval).",
        "original_32_regression": {k: v for k, v in reg_32.items() if k != "per_query"},
        "unseen_24_regression": {k: v for k, v in reg_24.items() if k != "per_query"},
        "held_out_16_regression": {k: v for k, v in reg_16.items() if k != "per_query"},
    }

    (out_dir / "rag_performance.json").write_text(json.dumps(perf_report, indent=2), encoding="utf-8")
    (out_dir / "rag_cache_evaluation.json").write_text(json.dumps(cache_report, indent=2), encoding="utf-8")
    (out_dir / "rag_quality_regression.json").write_text(json.dumps(reg_report, indent=2), encoding="utf-8")

    md = [
        "# Phase 7 Hybrid RAG Optimization & Regression Report",
        "",
        f"Measured at: `{perf_report['measured_at']}`",
        "",
        "## Frozen Phase 7 Evaluation Set (Cold Uncached vs Warm Cached — Reported Separately)",
        "| Condition | Precision@5 | Recall@5 | MRR | Citation Correctness | OOV Handling | Mean Latency (ms) | P95 Latency (ms) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
        f"| Cold Uncached (`use_cache=False`) | {cold_p7['precision_at_k']} | {cold_p7['recall_at_k']} | {cold_p7['mrr']} | {cold_p7['citation_correctness']} | {cold_p7['insufficient_evidence_handling']} | {cold_p7['mean_latency_ms']} | {cold_p7['p95_latency_ms']} |",
        f"| Warm Cached (`use_cache=True`) | {warm_p7['precision_at_k']} | {warm_p7['recall_at_k']} | {warm_p7['mrr']} | {warm_p7['citation_correctness']} | {warm_p7['insufficient_evidence_handling']} | {warm_p7['mean_latency_ms']} | {warm_p7['p95_latency_ms']} |",
        "",
        f"- **Cache Hit Rate (after warm pass)**: `{stats_after_warm['levels']['hybrid_results']['hit_rate']}` | Memory: `{stats_after_warm['total_approx_kb']} KB` | Invalidation verified: `{invalidation_ok}`",
        "",
        "## Historical Regression Suites (Uncached)",
        "| Suite | Queries | Recall@5 | MRR | OOV Handling | Mean Latency (ms) |",
        "| --- | --- | --- | --- | --- | --- |",
        f"| Original 32 Regression | 32 | {reg_32['recall_at_k']} | {reg_32['mrr']} | {reg_32['insufficient_evidence_handling']} | {reg_32['mean_latency_ms']} |",
        f"| Unseen 24 Regression | 24 | {reg_24['recall_at_k']} | {reg_24['mrr']} | {reg_24['insufficient_evidence_handling']} | {reg_24['mean_latency_ms']} |",
        f"| Held-Out 16 Regression | 16 | {reg_16['recall_at_k']} | {reg_16['mrr']} | {reg_16['insufficient_evidence_handling']} | {reg_16['mean_latency_ms']} |",
    ]
    (out_dir / "rag_optimization.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    print(json.dumps({
        "ok": True,
        "cold_mean_ms": cold_p7["mean_latency_ms"],
        "warm_mean_ms": warm_p7["mean_latency_ms"],
        "cold_recall_5": cold_p7["recall_at_k"],
        "oov_handling": cold_p7["insufficient_evidence_handling"],
        "cache_invalidation_ok": invalidation_ok,
        "reg_32_recall": reg_32["recall_at_k"],
        "reg_24_recall": reg_24["recall_at_k"],
        "reg_16_recall": reg_16["recall_at_k"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
