"""Subphase 7.2: Run comprehensive leakage-resistant ML generalization & unknown-threat evaluation."""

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

from ml.generalization import PROCESSED_PARQUET, SCHEMA_PATH, run_comprehensive_generalization_audit


def _build_dataset_availability_block() -> Dict[str, Any]:
    manifest_p = ROOT / "data" / "metadata" / "dataset_manifest.json"
    manifest = json.loads(manifest_p.read_text(encoding="utf-8")) if manifest_p.exists() else {}
    ds_map = manifest.get("datasets", {})
    return {
        "cicids2018": {
            "status": ds_map.get("cicids2018", {}).get("status", "downloaded"),
            "cleaned_parquet": str(PROCESSED_PARQUET.relative_to(ROOT)),
            "cross_dataset_evaluation_possible": False,
        },
        "cicids2017": {
            "status": ds_map.get("cicids2017", {}).get("status", "blocked"),
            "reason": ds_map.get("cicids2017", {}).get("error", "Manual registration form required at UNB CIC portal."),
            "required_manual_action": "Submit registration at https://www.unb.ca/cic/datasets/ids-2017.html -> download MachineLearningCSV.zip.",
            "expected_format": "MachineLearningCVE CSV files inside ZIP",
            "expected_destination": "data/raw/cicids2017/",
        },
        "unsw_nb15": {
            "status": ds_map.get("unsw_nb15", {}).get("status", "blocked"),
            "reason": ds_map.get("unsw_nb15", {}).get("error", "Official UNSW page returned HTTP 503 / mirror requires manual registration."),
            "required_manual_action": "Download UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv from official UNSW research portal.",
            "expected_format": "CSV",
            "expected_destination": "data/raw/unsw_nb15/",
        },
        "loghub": {
            "status": ds_map.get("loghub", {}).get("status", "downloaded"),
            "role": "System & authentication log domain (kept separate from network flow schema).",
        },
    }


def _plot_calibration_and_fpr(gen_report: Dict[str, Any], plots_dir: Path) -> None:
    plots_dir.mkdir(parents=True, exist_ok=True)
    strat = gen_report["splits"]["stratified_holdout"]
    raw_cal = strat["raw_xgb"]["calibration_uncalibrated"]
    sig_cal = strat["engineered_calibrated_xgb"]["calibration_calibrated"]

    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    ax.plot([0, 1], [0, 1], linestyle="--", color="#858994", label="Perfect Calibration")
    if raw_cal.get("reliability_bins"):
        xs = [b["mean_confidence"] for b in raw_cal["reliability_bins"]]
        ys = [b["empirical_positive_rate"] for b in raw_cal["reliability_bins"]]
        ax.plot(xs, ys, marker="o", label=f"Uncalibrated Raw XGB (ECE={raw_cal.get('ece')})")
    if sig_cal.get("reliability_bins"):
        xs2 = [b["mean_confidence"] for b in sig_cal["reliability_bins"]]
        ys2 = [b["empirical_positive_rate"] for b in sig_cal["reliability_bins"]]
        ax.plot(xs2, ys2, marker="s", label=f"Sigmoid Calibrated Eng XGB (ECE={sig_cal.get('ece')})")
    ax.set_title("Probability Calibration Reliability Diagram (Stratified Holdout)")
    ax.set_xlabel("Mean Predicted Attack Probability")
    ax.set_ylabel("Empirical Attack Fraction")
    ax.grid(True, alpha=0.3)
    ax.legend(fontsize=8.5)
    fig.tight_layout()
    fig.savefig(plots_dir / "calibration_reliability.png", dpi=140)
    plt.close(fig)

    # Fixed-FPR Unknown Threat Recall Curve across LODO days
    fig2, ax2 = plt.subplots(figsize=(6.8, 4.4))
    for day_name, payload in gen_report["splits"]["leave_one_capture_day_out"].items():
        short_day = day_name.split("_Traffic")[0]
        curve = payload["engineered_calibrated_xgb"]["unknown_threat_detection"].get("recall_vs_fpr_curve", [])
        if curve:
            ax2.plot([p["fpr"] for p in curve], [p["unknown_recall"] for p in curve], marker="o", label=short_day)
    ax2.set_title("Unknown-Threat Anomaly Recall vs Benign FPR (LODO Engineered)")
    ax2.set_xlabel("Benign False Positive Rate (FPR)")
    ax2.set_ylabel("Unseen Capture-Day Attack Recall")
    ax2.grid(True, alpha=0.3)
    ax2.legend(fontsize=8.5)
    fig2.tight_layout()
    fig2.savefig(plots_dir / "unknown_threat_fpr_curve.png", dpi=140)
    plt.close(fig2)


def main() -> int:
    if not PROCESSED_PARQUET.exists() or not SCHEMA_PATH.exists():
        print("Processed CICIDS2018 parquet/schema missing; run preprocess_datasets.py first.", file=sys.stderr)
        return 1

    df = pd.read_parquet(PROCESSED_PARQUET)
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    gen_report = run_comprehensive_generalization_audit(df, schema)
    gen_report["evaluated_at"] = datetime.now(timezone.utc).isoformat()
    gen_report["dataset_availability"] = _build_dataset_availability_block()

    out_dir = ROOT / "reports" / "phase7"
    out_dir.mkdir(parents=True, exist_ok=True)
    _plot_calibration_and_fpr(gen_report, out_dir / "plots")

    (out_dir / "ml_generalization.json").write_text(json.dumps(gen_report, indent=2), encoding="utf-8")

    # Separate calibration & unknown-threat focused artifacts
    cal_report = {
        "evaluated_at": gen_report["evaluated_at"],
        "stratified_holdout": {
            "uncalibrated_raw_xgb": gen_report["splits"]["stratified_holdout"]["raw_xgb"]["calibration_uncalibrated"],
            "sigmoid_calibrated_engineered_xgb": gen_report["splits"]["stratified_holdout"]["engineered_calibrated_xgb"]["calibration_calibrated"],
        },
        "related_flow_grouped": {
            "uncalibrated_raw_xgb": gen_report["splits"]["related_flow_grouped"]["raw_xgb"]["calibration_uncalibrated"],
            "sigmoid_calibrated_engineered_xgb": gen_report["splits"]["related_flow_grouped"]["engineered_calibrated_xgb"]["calibration_calibrated"],
        },
    }
    (out_dir / "calibration_report.json").write_text(json.dumps(cal_report, indent=2), encoding="utf-8")

    unk_report = {
        "evaluated_at": gen_report["evaluated_at"],
        "leave_one_capture_day_out": {
            day: {
                "excluded_attacks": v["excluded_attack_families"],
                "raw_xgb_fixed_fpr": v["raw_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"],
                "engineered_fixed_fpr": v["engineered_calibrated_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"],
                "engineered_roc_auc": v["engineered_calibrated_xgb"]["unknown_threat_detection"]["anomaly_roc_auc"],
                "engineered_pr_auc": v["engineered_calibrated_xgb"]["unknown_threat_detection"]["anomaly_pr_auc"],
            }
            for day, v in gen_report["splits"]["leave_one_capture_day_out"].items()
        },
        "leave_one_attack_family_out": {
            fam: {
                "excluded_family_rows": v["excluded_family_rows"],
                "raw_xgb_fixed_fpr": v["raw_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"],
                "engineered_fixed_fpr": v["engineered_calibrated_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"],
                "engineered_roc_auc": v["engineered_calibrated_xgb"]["unknown_threat_detection"]["anomaly_roc_auc"],
            }
            for fam, v in gen_report["splits"]["leave_one_attack_family_out"].items()
        },
    }
    (out_dir / "unknown_threat_evaluation.json").write_text(json.dumps(unk_report, indent=2), encoding="utf-8")

    # Concise summary output
    summary = {
        "ok": True,
        "dedup_rows": gen_report["deduplicated_rows"],
        "stratified_cal_ece_before": cal_report["stratified_holdout"]["uncalibrated_raw_xgb"].get("ece"),
        "stratified_cal_ece_after": cal_report["stratified_holdout"]["sigmoid_calibrated_engineered_xgb"].get("ece"),
        "lodo_summary": {
            day.split("_Traffic")[0]: {
                "raw_5pct": v["raw_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]["unknown_threat_recall"],
                "eng_5pct": v["engineered_calibrated_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]["unknown_threat_recall"],
                "eng_ben_fpr_at_5pct": v["engineered_calibrated_xgb"]["unknown_threat_detection"]["fixed_fpr_operating_points"]["fpr_5pct"]["measured_benign_fpr"],
            }
            for day, v in gen_report["splits"]["leave_one_capture_day_out"].items()
        },
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
