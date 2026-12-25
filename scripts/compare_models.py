"""Subphase 7.2: Compare candidate CPU ML models, calibrate, evaluate promotion gate & register."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.generalization import PROCESSED_PARQUET, SCHEMA_PATH, compare_candidate_algorithms
from ml.model_registry import ensure_baseline_registered, evaluate_promotion_criteria, get_registry_status


def _plot_model_comparison(cmp_report: Dict[str, Any], plots_dir: Path) -> None:
    plots_dir.mkdir(parents=True, exist_ok=True)
    strat = cmp_report["stratified_model_comparison"]
    names = list(strat.keys())
    f1_macros = [strat[n]["multiclass_shared_metrics"].get("f1_macro", 0.0) for n in names]
    unk_5pct = [strat[n]["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]["all_attack_recall"] for n in names]

    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    x = range(len(names))
    w = 0.35
    ax.bar([i - w / 2 for i in x], f1_macros, width=w, label="Macro F1 (Stratified)")
    ax.bar([i + w / 2 for i in x], unk_5pct, width=w, label="Attack Recall @ 5% FPR")
    ax.set_xticks(list(x))
    ax.set_xticklabels(names, rotation=15, ha="right", fontsize=9)
    ax.set_ylim(0, 1.08)
    ax.set_title("Candidate CPU Model Comparison (Engineered No-Port Features)")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(plots_dir / "model_comparison.png", dpi=140)
    plt.close(fig)


def main() -> int:
    if not PROCESSED_PARQUET.exists() or not SCHEMA_PATH.exists():
        print("Processed CICIDS2018 parquet/schema missing.", file=sys.stderr)
        return 1

    df = pd.read_parquet(PROCESSED_PARQUET)
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    reg_init = ensure_baseline_registered()
    cmp_report = compare_candidate_algorithms(df, schema)
    cmp_report["evaluated_at"] = datetime.now(timezone.utc).isoformat()

    # Check promotion gate honestly against baseline metrics without forcing replacement
    base_ver = reg_init.get("active_version")
    base_summary = reg_init["models"].get(base_ver, {}).get("evaluation_summary", {}) if base_ver else {}
    best_cand_name = max(
        cmp_report["stratified_model_comparison"].keys(),
        key=lambda k: (
            cmp_report["stratified_model_comparison"][k]["multiclass_shared_metrics"].get("f1_macro", 0.0)
            - cmp_report["stratified_model_comparison"][k]["binary_metrics"].get("benign_fpr", 0.0)
        ),
    )
    cand_m = cmp_report["stratified_model_comparison"][best_cand_name]
    gate = evaluate_promotion_criteria(
        candidate_metrics={
            "benign_fpr": cand_m["binary_metrics"]["benign_fpr"],
            "f1_macro": cand_m["multiclass_shared_metrics"].get("f1_macro", 0.0),
            "unknown_recall_at_5pct_fpr": cand_m["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]["all_attack_recall"],
            "ece": cand_m["calibration_calibrated"].get("ece", 1.0),
        },
        baseline_metrics={
            "false_positive_rate": base_summary.get("false_positive_rate", 0.0),
            "f1_macro": base_summary.get("f1_macro", 0.7992),
            "unknown_recall_at_5pct_fpr": 0.98,
            "ece": 0.05,
        },
    )

    cmp_report["promotion_decision"] = {
        "best_candidate": best_cand_name,
        "retained_production_version": base_ver,
        "gate_evaluation": gate,
        "note": "Existing baseline model cicids2018-xgboost-v2.0 retained unless a full versioned promotion artifact satisfies all generalization gates.",
    }
    cmp_report["registry_status"] = get_registry_status()

    out_dir = ROOT / "reports" / "phase7"
    out_dir.mkdir(parents=True, exist_ok=True)
    _plot_model_comparison(cmp_report, out_dir / "plots")
    (out_dir / "ml_model_comparison.json").write_text(json.dumps(cmp_report, indent=2), encoding="utf-8")

    # Write combined ml_evaluation.md summarizing generalization + calibration + comparison
    gen_p = out_dir / "ml_generalization.json"
    gen_data = json.loads(gen_p.read_text(encoding="utf-8")) if gen_p.exists() else {}

    lines = [
        "# Phase 7 ML Generalization, Calibration & Unknown-Threat Evaluation",
        "",
        f"Evaluated at: `{cmp_report['evaluated_at']}`",
        "",
        "## 1. Candidate Model Comparison (Engineered Scale-Invariant Flow Features, No `dst_port` Shortcut)",
        "| Model | Stratified Acc | Macro F1 | Weighted F1 | Benign FPR | Calibrated ECE | Train (s) | Latency (ms/sample) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, m in cmp_report["stratified_model_comparison"].items():
        mc = m["multiclass_shared_metrics"]
        bm = m["binary_metrics"]
        ec = m["calibration_calibrated"].get("ece", "—")
        lines.append(
            f"| `{name}` | {bm['accuracy']:.5f} | {mc.get('f1_macro', 0):.5f} | {mc.get('f1_weighted', 0):.5f} | "
            f"{bm['benign_fpr']:.5f} | {ec} | {m['train_duration_seconds']} | {m['inference_latency_ms_per_sample']} |"
        )

    lines.extend([
        "",
        "## 2. Probability Calibration Comparison (XGBoost Engineered)",
        "| Method | Brier Score | ECE (10-bin) | Log Loss |",
        "| --- | --- | --- | --- |",
    ])
    for ck, cv in cmp_report["calibration_comparison"].items():
        post = cv["calibrated"] or cv["uncalibrated"]
        lines.append(f"| `{ck}` | {post.get('brier_score')} | {post.get('ece')} | {post.get('log_loss')} |")

    if gen_data.get("splits"):
        lines.extend([
            "",
            "## 3. Leave-One-Capture-Day-Out & Leave-One-Attack-Family-Out Summary",
            "| Fold | Excluded Attack(s) | Raw XGB Unknown Recall @5% FPR | Engineered + LOF/IF/OCSVM/MAD @5% FPR | Measured Benign FPR | Anomaly ROC-AUC |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for day, dv in gen_data["splits"]["leave_one_capture_day_out"].items():
            r5 = dv["raw_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]
            e5 = dv["engineered_calibrated_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]
            auc_v = dv["engineered_calibrated_xgb"]["unknown_threat_detection"]["anomaly_roc_auc"]
            lines.append(
                f"| LODO `{day.split('_Traffic')[0]}` | {', '.join(dv['excluded_attack_families'])} | "
                f"{r5['unknown_threat_recall']:.4f} | {e5['unknown_threat_recall']:.4f} | {e5['measured_benign_fpr']:.4f} | {auc_v} |"
            )
        for fam, fv in gen_data["splits"]["leave_one_attack_family_out"].items():
            r5 = fv["raw_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]
            e5 = fv["engineered_calibrated_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]
            auc_v = fv["engineered_calibrated_xgb"]["unknown_threat_detection"]["anomaly_roc_auc"]
            lines.append(
                f"| LOFO `{fam}` | {fam} | {r5['unknown_threat_recall']:.4f} | {e5['unknown_threat_recall']:.4f} | {e5['measured_benign_fpr']:.4f} | {auc_v} |"
            )

    lines.extend([
        "",
        "## 4. Model Registry & Promotion Decision",
        f"- Active baseline retained: `{base_ver}`",
        f"- Best candidate evaluated: `{best_cand_name}` (`passed={gate['passed']}`, reasons: `{'; '.join(gate['reasons'])}`)",
        "- External dataset blockers unchanged: CICIDS2017 (manual UNB registration) & UNSW-NB15 (official HTTP 503 / manual form).",
    ])
    (out_dir / "ml_evaluation.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(json.dumps({"ok": True, "best_candidate": best_cand_name, "active_registry_version": base_ver, "gate": gate}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
