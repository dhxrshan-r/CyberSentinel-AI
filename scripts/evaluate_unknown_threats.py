"""Tasks 7, 8 & 11: Independent Unknown-Threat Evaluation + Held-Out RAG Evidence Validation Benchmark."""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.preprocessing import build_tabular_preprocessor
from ml.unknown_threat import fit_unknown_threat_reference, score_unknown_threat_layers
from rag.retriever import query_knowledge
from tools.knowledge_tools import search_security_knowledge

PROCESSED_PARQUET = ROOT / "data" / "processed" / "network_traffic" / "cicids2018" / "cicids2018_cleaned.parquet"
SCHEMA_PATH = ROOT / "data" / "processed" / "training" / "cicids2018" / "feature_schema.json"
REPORTS_DIR = ROOT / "reports"

# Held-out RAG benchmark strictly disjoint from scripts/evaluate_rag.py AND scripts/audit_generalization.py
HELD_OUT_RAG_QUERIES: List[Dict[str, Any]] = [
    # Answerable held-out queries (10)
    {"id": "ho_cve_1", "query": "Severity and CVSS score of CVE-2025-14754", "expected_ids": ["nvd_cve::CVE-2025-14754"], "expected_keywords": ["cve-2025-14754", "8.8"]},
    {"id": "ho_cve_2", "query": "CISA KEV details for CVE-2026-123903 Broadcom VMware vCenter Server", "expected_ids": ["cisa_kev::CVE-2026-123903"], "expected_keywords": ["cve-2026-123903", "vmware"]},
    {"id": "ho_cve_3", "query": "CISA KEV record for CVE-2026-136858 JetBrains TeamCity", "expected_ids": ["cisa_kev::CVE-2026-136858"], "expected_keywords": ["cve-2026-136858", "teamcity"]},
    {"id": "ho_mit_1", "query": "Explain MITRE ATT&CK T1113 Screen Capture", "expected_ids": ["mitre_technique::T1113"], "expected_keywords": ["t1113", "screen capture"]},
    {"id": "ho_mit_2", "query": "Describe MITRE ATT&CK T1037 Boot or Logon Initialization Scripts", "expected_ids": ["mitre_technique::T1037"], "expected_keywords": ["t1037", "initialization"]},
    {"id": "ho_mit_3", "query": "MITRE mitigation M1035 Limit Access to Resource Over Network", "expected_ids": ["mitre_mitigation::M1035"], "expected_keywords": ["m1035", "network"]},
    {"id": "ho_mit_4", "query": "MITRE mitigation M1031 Privileged Account Management controls", "expected_ids": ["mitre_mitigation::M1031"], "expected_keywords": ["m1031", "privileged"]},
    {"id": "ho_def_1", "query": "OWASP A06 Vulnerable and Outdated Components remediation", "expected_prefixes": ["owasp::A06"], "expected_keywords": ["components", "outdated"]},
    {"id": "ho_sig_1", "query": "Sigma detection rule for Linux Capabilities Discovery", "expected_ids": ["sigma::fe10751f-1995-40a5-aaa2-c97ccb4123fe"], "expected_keywords": ["capabilities", "linux"]},
    {"id": "ho_sig_2", "query": "Auditd Sigma rule for Remove Immutable File Attribute", "expected_ids": ["sigma::a5b977d6-8a81-4475-91b9-49dbfcd941f7"], "expected_keywords": ["immutable", "auditd"]},

    # Insufficient-evidence / domain-adjacent OOV probes (6)
    {"id": "ho_oov_1", "query": "Retrieve CVE-1850-44444 legacy mainframe details", "insufficient_expected": True},
    {"id": "ho_oov_2", "query": "Explain MITRE ATT&CK technique T9998", "insufficient_expected": True},
    {"id": "ho_oov_3", "query": "Proprietary Nebula Firewall Firmware checksum table", "insufficient_expected": True},
    {"id": "ho_oov_4", "query": "Acme Quantum VPN BIOS serial calibration timing", "insufficient_expected": True},
    {"id": "ho_oov_5", "query": "Best sourdough hydration ratio and baking temperature", "insufficient_expected": True},
    {"id": "ho_oov_6", "query": "Jupiter probe hydrazine thruster valve inspection schedule", "insufficient_expected": True},
]


def _eval_split(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    feature_cols: List[str],
    numeric_cols: List[str],
    categorical_cols: List[str],
    label: str,
) -> Dict[str, Any]:
    pre = build_tabular_preprocessor(numeric_cols, categorical_cols)
    X_tr = np.asarray(pre.fit_transform(train_df[feature_cols]), dtype=np.float32)
    X_va = np.asarray(pre.transform(val_df[feature_cols]), dtype=np.float32)
    X_te = np.asarray(pre.transform(test_df[feature_cols]), dtype=np.float32)

    le = LabelEncoder()
    y_tr = le.fit_transform(train_df["normalized_label"].astype(str))
    class_names = list(le.classes_)
    benign_idx = class_names.index("Benign") if "Benign" in class_names else 0

    clf = XGBClassifier(
        n_estimators=120,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.85,
        colsample_bytree=0.85,
        eval_metric="mlogloss",
        n_jobs=-1,
        random_state=42,
    )
    clf.fit(X_tr, y_tr)

    y_tr_bin = train_df["binary_label"].astype(int).to_numpy()
    y_va_bin = val_df["binary_label"].astype(int).to_numpy()
    y_te_bin = test_df["binary_label"].astype(int).to_numpy()

    # Fit benign anomaly/OOD detectors & temperature calibration strictly on train/val (never test)
    ref = fit_unknown_threat_reference(X_tr, y_tr_bin, X_va, y_va_bin, clf=clf, benign_idx=benign_idx)

    # 1. Original Supervised-only binary predictions
    sup_idx = clf.predict(X_te)
    sup_bin = (sup_idx != benign_idx).astype(int)
    tn_s, fp_s, fn_s, tp_s = (int(x) for x in confusion_matrix(y_te_bin, sup_bin, labels=[0, 1]).ravel())

    # 2. Combined 5-layer detection (alerts/escalates on known_suspicious OR anomalous_unknown OR uncertain_prediction)
    t0 = time.perf_counter()
    layered = score_unknown_threat_layers(X_te, clf, class_names, benign_idx, ref)
    lat_ms = (time.perf_counter() - t0) * 1000.0
    comb_bin = np.array([1 if p["escalate_to_agent"] else 0 for p in layered], dtype=int)
    tn_c, fp_c, fn_c, tp_c = (int(x) for x in confusion_matrix(y_te_bin, comb_bin, labels=[0, 1]).ravel())
    pr_c, rc_c, f1_c, _ = precision_recall_fscore_support(y_te_bin, comb_bin, average="binary", zero_division=0)

    outcomes_dist: Dict[str, int] = {}
    for p in layered:
        outcomes_dist[p["outcome"]] = outcomes_dist.get(p["outcome"], 0) + 1

    return {
        "split": label,
        "train_rows": int(len(train_df)),
        "val_rows": int(len(val_df)),
        "test_rows": int(len(test_df)),
        "calibrated_temperature": ref["temperature"],
        "supervised_only": {
            "accuracy": round(float(accuracy_score(y_te_bin, sup_bin)), 5),
            "benign_fpr": round(fp_s / max(fp_s + tn_s, 1), 5),
            "attack_recall": round(tp_s / max(tp_s + fn_s, 1), 5),
            "fnr": round(fn_s / max(fn_s + tp_s, 1), 5),
        },
        "combined_layered_pipeline": {
            "accuracy": round(float(accuracy_score(y_te_bin, comb_bin)), 5),
            "precision": round(float(pr_c), 5),
            "unknown_and_attack_recall": round(float(rc_c), 5),
            "f1_binary": round(float(f1_c), 5),
            "benign_fpr": round(fp_c / max(fp_c + tn_c, 1), 5),
            "fnr": round(fn_c / max(fn_c + tp_c, 1), 5),
            "latency_ms_total": round(lat_ms, 2),
            "latency_ms_per_sample": round(lat_ms / max(len(test_df), 1), 4),
            "outcome_distribution": outcomes_dist,
        },
    }


def run_unknown_threat_eval() -> Dict[str, Any]:
    df = pd.read_parquet(PROCESSED_PARQUET)
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    f_cols, n_cols, c_cols = schema["feature_cols"], schema["numeric_cols"], schema["categorical_cols"]
    df = df.copy()
    df["ts_parsed"] = pd.to_datetime(df["timestamp_iso"], errors="coerce")

    # 1. Within-day temporal (60% train, 15% val, 25% test chronological per capture day)
    tr_p, va_p, te_p = [], [], []
    for _, grp in df.groupby("source_file", sort=True):
        gs = grp.sort_values("ts_parsed", kind="mergesort")
        n = len(gs)
        tr_p.append(gs.iloc[: int(0.6 * n)])
        va_p.append(gs.iloc[int(0.6 * n) : int(0.75 * n)])
        te_p.append(gs.iloc[int(0.75 * n) :])
    within_res = _eval_split(
        pd.concat(tr_p, ignore_index=True),
        pd.concat(va_p, ignore_index=True),
        pd.concat(te_p, ignore_index=True),
        f_cols,
        n_cols,
        c_cols,
        "within_day_temporal_holdout",
    )

    # 2. Related-flow grouped split
    groups = df["source_file"].astype(str) + "|" + df["timestamp_iso"].astype(str).str.slice(0, 16) + "|" + df["dst_port"].astype(str)
    gss1 = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)
    dev_idx, te_idx = next(gss1.split(df, df["normalized_label"], groups=groups))
    dev_df = df.iloc[dev_idx].reset_index(drop=True)
    dev_groups = groups.iloc[dev_idx].reset_index(drop=True)
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    tr2_idx, va2_idx = next(gss2.split(dev_df, dev_df["normalized_label"], groups=dev_groups))
    grouped_res = _eval_split(
        dev_df.iloc[tr2_idx].reset_index(drop=True),
        dev_df.iloc[va2_idx].reset_index(drop=True),
        df.iloc[te_idx].reset_index(drop=True),
        f_cols,
        n_cols,
        c_cols,
        "related_flow_grouped_split",
    )

    # 3. Leave-One-Capture-Day-Out (True unseen attack-family generalization!)
    lodo_results = {}
    for held_day in sorted(df["source_file"].unique()):
        dev_day = df[df["source_file"] != held_day].reset_index(drop=True)
        te_day = df[df["source_file"] == held_day].reset_index(drop=True)
        gss_lodo = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
        day_groups = dev_day["timestamp_iso"].astype(str).str.slice(0, 16)
        tr_d, va_d = next(gss_lodo.split(dev_day, dev_day["normalized_label"], groups=day_groups))
        lodo_results[held_day] = _eval_split(
            dev_day.iloc[tr_d].reset_index(drop=True),
            dev_day.iloc[va_d].reset_index(drop=True),
            te_day,
            f_cols,
            n_cols,
            c_cols,
            f"leave_one_day_out::{held_day}",
        )

    # 4. Held-out RAG relevance evaluation (preserving unseen_rag_evaluation.json untouched)
    rag_ans_rows = []
    rag_oov_rows = []
    for q in HELD_OUT_RAG_QUERIES:
        t0 = time.perf_counter()
        out = search_security_knowledge(q["query"], top_k=5, similarity_threshold=0.25, mode="hybrid")
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if q.get("insufficient_expected"):
            rag_oov_rows.append({"id": q["id"], "abstained_cleanly": bool(out.insufficient_knowledge), "returned_hits": out.total_hits, "reason": out.sufficiency_reason})
            continue
        hits = out.results
        exp_ids = set(q.get("expected_ids", []))
        exp_prefs = q.get("expected_prefixes", [])
        rel = [1 if (h.document_id in exp_ids or any(h.document_id.startswith(p) for p in exp_prefs)) else 0 for h in hits]
        rag_ans_rows.append(
            {
                "id": q["id"],
                "recall_at_5": 1.0 if any(rel) else 0.0,
                "rr": next((1.0 / i for i, r in enumerate(rel, 1) if r), 0.0),
                "citation_ok": all(bool(h.source_url and h.document_id) for h in hits) if hits else False,
                "latency_ms": lat_ms,
            }
        )

    rag_held_out_summary = {
        "total_queries": len(HELD_OUT_RAG_QUERIES),
        "answerable_queries": len(rag_ans_rows),
        "insufficient_queries": len(rag_oov_rows),
        "recall_at_5": round(sum(r["recall_at_5"] for r in rag_ans_rows) / max(len(rag_ans_rows), 1), 4),
        "mrr": round(sum(r["rr"] for r in rag_ans_rows) / max(len(rag_ans_rows), 1), 4),
        "citation_correctness": round(sum(1 for r in rag_ans_rows if r["citation_ok"]) / max(len(rag_ans_rows), 1), 4),
        "insufficient_evidence_handling": round(sum(1 for r in rag_oov_rows if r["abstained_cleanly"]) / max(len(rag_oov_rows), 1), 4),
        "oov_details": rag_oov_rows,
    }

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": "cicids2018",
        "tradeoff_note": (
            "Layered Benign-reference anomaly detectors (IsolationForest + Robust MAD + OneClassSVM calibrated on validation data) "
            "improve zero-shot detection of unseen capture-day attack families relative to supervised XGBoost alone, at a measured trade-off "
            "against Benign FPR. Cross-day feature shift remains an honest limitation where CICIDS2017/UNSW-NB15 remain unavailable."
        ),
        "within_day_temporal_holdout": within_res,
        "related_flow_grouped_split": grouped_res,
        "leave_one_capture_day_out": lodo_results,
        "held_out_rag_relevance_evaluation": rag_held_out_summary,
    }
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "unknown_threat_evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> int:
    rep = run_unknown_threat_eval()
    summary = {
        "within_day_combined_acc": rep["within_day_temporal_holdout"]["combined_layered_pipeline"]["accuracy"],
        "grouped_combined_acc": rep["related_flow_grouped_split"]["combined_layered_pipeline"]["accuracy"],
        "lodo_comparison": {
            k: {
                "sup_recall": v["supervised_only"]["attack_recall"],
                "comb_recall": v["combined_layered_pipeline"]["unknown_and_attack_recall"],
                "comb_benign_fpr": v["combined_layered_pipeline"]["benign_fpr"],
            }
            for k, v in rep["leave_one_capture_day_out"].items()
        },
        "held_out_rag": {
            "recall_at_5": rep["held_out_rag_relevance_evaluation"]["recall_at_5"],
            "mrr": rep["held_out_rag_relevance_evaluation"]["mrr"],
            "insufficient_evidence_handling": rep["held_out_rag_relevance_evaluation"]["insufficient_evidence_handling"],
        },
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
