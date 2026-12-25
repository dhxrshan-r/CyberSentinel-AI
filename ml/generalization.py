"""Subphase 7.2: Leakage-resistant generalization, candidate model comparison & LOFO/LODO evaluator."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
import psutil
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, StratifiedShuffleSplit
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from ml.calibration import attack_probability_from_probs, evaluate_binary_calibration, fit_calibrated_classifier
from ml.feature_engineering import audit_feature_schema_for_shortcuts, engineer_flow_features, select_engineered_columns
from ml.preprocessing import build_tabular_preprocessor
from ml.unknown_detection import (
    compute_anomaly_score_vector,
    compute_uncertainty_signals,
    evaluate_unknown_detection_at_fixed_fpr,
    fit_benign_novelty_ensemble,
)

ROOT = Path(__file__).resolve().parent.parent
PROCESSED_PARQUET = ROOT / "data" / "processed" / "network_traffic" / "cicids2018" / "cicids2018_cleaned.parquet"
SCHEMA_PATH = ROOT / "data" / "processed" / "training" / "cicids2018" / "feature_schema.json"


def _make_candidate_estimator(algo: str, num_classes: int) -> Any:
    if algo == "logistic_regression":
        return LogisticRegression(max_iter=350, random_state=42)
    if algo == "random_forest":
        return RandomForestClassifier(n_estimators=120, max_depth=16, n_jobs=-1, random_state=42)
    if algo == "extra_trees":
        return ExtraTreesClassifier(n_estimators=140, max_depth=18, n_jobs=-1, random_state=42)
    if algo == "hist_gradient_boosting":
        return HistGradientBoostingClassifier(max_iter=120, max_depth=8, learning_rate=0.08, random_state=42)
    return XGBClassifier(
        n_estimators=120,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.85,
        colsample_bytree=0.85,
        eval_metric="mlogloss" if num_classes > 2 else "logloss",
        n_jobs=-1,
        random_state=42,
    )


def _evaluate_split_pipeline(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    feature_cols: List[str],
    numeric_cols: List[str],
    categorical_cols: List[str],
    algo: str = "xgboost",
    calibrate_method: str = "sigmoid",
    drop_port_shortcut: bool = True,
) -> Dict[str, Any]:
    proc = psutil.Process()
    rss_before = proc.memory_info().rss / (1024 * 1024)
    t_train0 = time.perf_counter()

    if drop_port_shortcut:
        tr_eng = engineer_flow_features(train_df, drop_shortcut_features=True)
        va_eng = engineer_flow_features(val_df, drop_shortcut_features=True)
        te_eng = engineer_flow_features(test_df, drop_shortcut_features=True)
        num_c, cat_c = select_engineered_columns(numeric_cols, categorical_cols, include_port=False)
        use_cols = num_c + cat_c
    else:
        tr_eng, va_eng, te_eng = train_df, val_df, test_df
        num_c, cat_c = list(numeric_cols), list(categorical_cols)
        use_cols = list(feature_cols)

    # Fit preprocessor ONLY on training data (zero data leakage)
    pre = build_tabular_preprocessor(num_c, cat_c)
    X_tr = np.asarray(pre.fit_transform(tr_eng[use_cols]), dtype=np.float32)
    X_va = np.asarray(pre.transform(va_eng[use_cols]), dtype=np.float32)
    X_te = np.asarray(pre.transform(te_eng[use_cols]), dtype=np.float32)

    le = LabelEncoder()
    y_tr = le.fit_transform(tr_eng["normalized_label"].astype(str))
    class_names = list(le.classes_)
    benign_idx = class_names.index("Benign") if "Benign" in class_names else 0

    clf = _make_candidate_estimator(algo, len(class_names))
    clf.fit(X_tr, y_tr)

    y_va_str = va_eng["normalized_label"].astype(str)
    va_known_mask = y_va_str.isin(set(class_names)).to_numpy()
    cal_clf = clf
    cal_status = "uncalibrated"
    if calibrate_method in {"sigmoid", "isotonic"} and int(va_known_mask.sum()) >= 40 and len(np.unique(le.transform(y_va_str[va_known_mask]))) >= 2:
        try:
            cal_clf = fit_calibrated_classifier(clf, X_va[va_known_mask], le.transform(y_va_str[va_known_mask]), method=calibrate_method)
            cal_status = calibrate_method
        except Exception:
            cal_clf = clf

    y_tr_bin = tr_eng["binary_label"].astype(int).to_numpy()
    y_va_bin = va_eng["binary_label"].astype(int).to_numpy()
    y_te_bin = te_eng["binary_label"].astype(int).to_numpy()

    anomaly_ens = fit_benign_novelty_ensemble(X_tr, y_tr_bin, X_val=X_va, y_val_bin=y_va_bin)
    train_duration_s = round(time.perf_counter() - t_train0, 3)
    rss_after = proc.memory_info().rss / (1024 * 1024)

    # Evaluate on held-out test set (never touched during fitting/calibration)
    t_inf0 = time.perf_counter()
    raw_probs = clf.predict_proba(X_te)
    cal_probs = cal_clf.predict_proba(X_te)
    anom_vecs = compute_anomaly_score_vector(X_te, anomaly_ens)
    inf_ms = (time.perf_counter() - t_inf0) * 1000.0

    raw_atk_p = attack_probability_from_probs(raw_probs, benign_idx)
    cal_atk_p = attack_probability_from_probs(cal_probs, benign_idx)
    uncertainty = compute_uncertainty_signals(cal_probs)

    y_te_str = te_eng["normalized_label"].astype(str)
    known_test_mask = y_te_str.isin(set(class_names)).to_numpy()
    unseen_test_mask = ~known_test_mask

    pred_bin = (cal_atk_p >= 0.50).astype(int)
    ben_mask = y_te_bin == 0
    atk_mask = y_te_bin == 1
    fpr = float(np.mean(pred_bin[ben_mask])) if int(ben_mask.sum()) > 0 else 0.0
    fnr = float(np.mean(pred_bin[atk_mask] == 0)) if int(atk_mask.sum()) > 0 else 0.0

    multiclass_m = {}
    if int(known_test_mask.sum()) > 0:
        y_te_known = le.transform(y_te_str[known_test_mask])
        pred_known = np.argmax(cal_probs[known_test_mask], axis=1)
        multiclass_m = {
            "evaluated_rows": int(known_test_mask.sum()),
            "accuracy": round(float(accuracy_score(y_te_known, pred_known)), 5),
            "balanced_accuracy": round(float(balanced_accuracy_score(y_te_known, pred_known)), 5),
            "f1_macro": round(float(f1_score(y_te_known, pred_known, average="macro", zero_division=0)), 5),
            "f1_weighted": round(float(f1_score(y_te_known, pred_known, average="weighted", zero_division=0)), 5),
        }

    cal_raw = evaluate_binary_calibration(y_te_bin, raw_atk_p) if len(np.unique(y_te_bin)) == 2 else {}
    cal_post = evaluate_binary_calibration(y_te_bin, cal_atk_p) if len(np.unique(y_te_bin)) == 2 else {}

    roc_auc = round(float(roc_auc_score(y_te_bin, cal_atk_p)), 5) if len(np.unique(y_te_bin)) == 2 else None
    pr_auc = round(float(average_precision_score(y_te_bin, cal_atk_p)), 5) if len(np.unique(y_te_bin)) == 2 else None

    unk_eval = evaluate_unknown_detection_at_fixed_fpr(
        y_test_bin=y_te_bin,
        supervised_attack_prob=cal_atk_p,
        anomaly_raw=anom_vecs["combined_raw"],
        uncertainty=uncertainty,
        fpr_thresholds=anomaly_ens["fpr_thresholds"],
        unseen_mask=unseen_test_mask if int(unseen_test_mask.sum()) > 0 else None,
    )

    return {
        "algorithm": algo,
        "feature_mode": "engineered_no_port" if drop_port_shortcut else "raw_baseline_with_port",
        "feature_count": len(use_cols),
        "calibration_method": cal_status,
        "train_rows": int(len(tr_eng)),
        "val_rows": int(len(va_eng)),
        "test_rows": int(len(te_eng)),
        "unseen_attack_rows": int(unseen_test_mask.sum()),
        "train_duration_seconds": train_duration_s,
        "inference_latency_ms_total": round(inf_ms, 3),
        "inference_latency_ms_per_sample": round(inf_ms / max(len(te_eng), 1), 4),
        "memory_delta_mb": round(rss_after - rss_before, 2),
        "binary_metrics": {
            "accuracy": round(float(accuracy_score(y_te_bin, pred_bin)), 5),
            "precision": round(float(precision_score(y_te_bin, pred_bin, zero_division=0)), 5),
            "recall": round(float(recall_score(y_te_bin, pred_bin, zero_division=0)), 5),
            "benign_fpr": round(fpr, 5),
            "attack_fnr": round(fnr, 5),
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
        },
        "multiclass_shared_metrics": multiclass_m,
        "calibration_uncalibrated": cal_raw,
        "calibration_calibrated": cal_post,
        "unknown_threat_detection": unk_eval,
    }


def _dedup_and_split_val(train_pool: pd.DataFrame, val_fraction: float = 0.20) -> Tuple[pd.DataFrame, pd.DataFrame]:
    sss = StratifiedShuffleSplit(n_splits=1, test_size=val_fraction, random_state=42)
    idx_tr, idx_va = next(sss.split(train_pool, train_pool["normalized_label"].astype(str)))
    return train_pool.iloc[idx_tr].reset_index(drop=True), train_pool.iloc[idx_va].reset_index(drop=True)


def run_comprehensive_generalization_audit(df: pd.DataFrame, schema: Dict[str, Any]) -> Dict[str, Any]:
    feature_cols = list(schema["feature_cols"])
    numeric_cols = list(schema["numeric_cols"])
    categorical_cols = list(schema["categorical_cols"])

    # Deduplicate cleanly on exact feature vectors to guard against train/eval duplicate leakage
    work = df.drop_duplicates(subset=feature_cols).reset_index(drop=True)
    shortcut_audit = audit_feature_schema_for_shortcuts(feature_cols)

    # 1. Stratified Holdout (60/20/20)
    sss1 = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    tr_val_idx, te_idx = next(sss1.split(work, work["normalized_label"].astype(str)))
    strat_tr, strat_va = _dedup_and_split_val(work.iloc[tr_val_idx].reset_index(drop=True))
    strat_te = work.iloc[te_idx].reset_index(drop=True)

    # 2. Chronological Holdout (sorted by timestamp/source order)
    if "timestamp" in work.columns:
        ordered = work.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    else:
        ordered = work.reset_index(drop=True)
    cut = int(len(ordered) * 0.80)
    chrono_tr, chrono_va = _dedup_and_split_val(ordered.iloc[:cut].reset_index(drop=True))
    chrono_te = ordered.iloc[cut:].reset_index(drop=True)

    # 3. Related-flow grouped split (dst_port + protocol flow tuple)
    grp_series = work["dst_port"].astype(str) + "::" + work["protocol"].astype(str)
    gss = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)
    gtr_idx, gte_idx = next(gss.split(work, work["binary_label"], groups=grp_series))
    grp_tr, grp_va = _dedup_and_split_val(work.iloc[gtr_idx].reset_index(drop=True))
    grp_te = work.iloc[gte_idx].reset_index(drop=True)

    # Evaluate Raw Baseline vs Engineered (no-port) across splits
    splits_out: Dict[str, Any] = {
        "stratified_holdout": {
            "raw_xgb": _evaluate_split_pipeline(strat_tr, strat_va, strat_te, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="none", drop_port_shortcut=False),
            "engineered_calibrated_xgb": _evaluate_split_pipeline(strat_tr, strat_va, strat_te, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="sigmoid", drop_port_shortcut=True),
        },
        "chronological_holdout": {
            "raw_xgb": _evaluate_split_pipeline(chrono_tr, chrono_va, chrono_te, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="none", drop_port_shortcut=False),
            "engineered_calibrated_xgb": _evaluate_split_pipeline(chrono_tr, chrono_va, chrono_te, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="sigmoid", drop_port_shortcut=True),
        },
        "related_flow_grouped": {
            "raw_xgb": _evaluate_split_pipeline(grp_tr, grp_va, grp_te, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="none", drop_port_shortcut=False),
            "engineered_calibrated_xgb": _evaluate_split_pipeline(grp_tr, grp_va, grp_te, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="sigmoid", drop_port_shortcut=True),
        },
        "leave_one_capture_day_out": {},
        "leave_one_attack_family_out": {},
    }

    # 4. Leave-One-Capture-Day-Out (LODO)
    for day_file in sorted(work["source_file"].dropna().unique()):
        tr_pool = work[work["source_file"] != day_file].reset_index(drop=True)
        te_day = work[work["source_file"] == day_file].reset_index(drop=True)
        tr_d, va_d = _dedup_and_split_val(tr_pool)
        excluded_attacks = sorted(set(te_day[te_day["binary_label"] == 1]["normalized_label"].astype(str)))
        splits_out["leave_one_capture_day_out"][day_file] = {
            "excluded_attack_families": excluded_attacks,
            "raw_xgb": _evaluate_split_pipeline(tr_d, va_d, te_day, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="none", drop_port_shortcut=False),
            "engineered_calibrated_xgb": _evaluate_split_pipeline(tr_d, va_d, te_day, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="sigmoid", drop_port_shortcut=True),
        }

    # 5. Leave-One-Attack-Family-Out (LOFO)
    attack_families = sorted([c for c in work["normalized_label"].astype(str).unique() if c != "Benign"])
    for fam in attack_families:
        fam_rows = work[work["normalized_label"].astype(str) == fam].reset_index(drop=True)
        other_rows = work[work["normalized_label"].astype(str) != fam].reset_index(drop=True)
        if len(fam_rows) < 15:
            continue
        sss_o = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
        tr_pool_i, te_ben_i = next(sss_o.split(other_rows, other_rows["normalized_label"].astype(str)))
        tr_f, va_f = _dedup_and_split_val(other_rows.iloc[tr_pool_i].reset_index(drop=True))
        te_f = pd.concat([other_rows.iloc[te_ben_i], fam_rows], ignore_index=True)
        splits_out["leave_one_attack_family_out"][fam] = {
            "excluded_attack_family": fam,
            "excluded_family_rows": int(len(fam_rows)),
            "raw_xgb": _evaluate_split_pipeline(tr_f, va_f, te_f, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="none", drop_port_shortcut=False),
            "engineered_calibrated_xgb": _evaluate_split_pipeline(tr_f, va_f, te_f, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="sigmoid", drop_port_shortcut=True),
        }

    return {
        "dataset": "cicids2018",
        "deduplicated_rows": int(len(work)),
        "feature_shortcut_audit": shortcut_audit,
        "splits": splits_out,
    }


def compare_candidate_algorithms(df: pd.DataFrame, schema: Dict[str, Any]) -> Dict[str, Any]:
    """Compare LR, RF, ExtraTrees, HistGradientBoosting, XGBoost + Sigmoid/Isotonic calibration."""
    feature_cols = list(schema["feature_cols"])
    numeric_cols = list(schema["numeric_cols"])
    categorical_cols = list(schema["categorical_cols"])
    work = df.drop_duplicates(subset=feature_cols).reset_index(drop=True)

    # Stratified split for supervised + calibration comparison AND grouped split for robustness
    sss1 = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    tr_val_idx, te_idx = next(sss1.split(work, work["normalized_label"].astype(str)))
    tr_df, va_df = _dedup_and_split_val(work.iloc[tr_val_idx].reset_index(drop=True))
    te_df = work.iloc[te_idx].reset_index(drop=True)

    algos = ["logistic_regression", "random_forest", "extra_trees", "hist_gradient_boosting", "xgboost"]
    strat_results = {}
    for a in algos:
        strat_results[a] = _evaluate_split_pipeline(
            tr_df, va_df, te_df, feature_cols, numeric_cols, categorical_cols,
            algo=a, calibrate_method="sigmoid", drop_port_shortcut=True,
        )

    # Sigmoid vs Isotonic calibration comparison on XGBoost
    cal_cmp = {
        "uncalibrated": _evaluate_split_pipeline(tr_df, va_df, te_df, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="none", drop_port_shortcut=True),
        "sigmoid": strat_results["xgboost"],
        "isotonic": _evaluate_split_pipeline(tr_df, va_df, te_df, feature_cols, numeric_cols, categorical_cols, algo="xgboost", calibrate_method="isotonic", drop_port_shortcut=True),
    }

    # LODO generalization comparison across top tree/boosting candidates
    lodo_day = sorted(work["source_file"].dropna().unique())[0]
    tr_pool = work[work["source_file"] != lodo_day].reset_index(drop=True)
    te_day = work[work["source_file"] == lodo_day].reset_index(drop=True)
    tr_d, va_d = _dedup_and_split_val(tr_pool)
    lodo_cmp = {}
    for a in ["random_forest", "extra_trees", "hist_gradient_boosting", "xgboost"]:
        lodo_cmp[a] = _evaluate_split_pipeline(
            tr_d, va_d, te_day, feature_cols, numeric_cols, categorical_cols,
            algo=a, calibrate_method="sigmoid", drop_port_shortcut=True,
        )

    return {
        "dataset": "cicids2018",
        "stratified_model_comparison": strat_results,
        "calibration_comparison": {
            k: {
                "calibration_method": v["calibration_method"],
                "uncalibrated": v["calibration_uncalibrated"],
                "calibrated": v["calibration_calibrated"],
                "macro_f1": v["multiclass_shared_metrics"].get("f1_macro"),
            }
            for k, v in cal_cmp.items()
        },
        "lodo_day_model_comparison": {"held_out_day": lodo_day, "models": lodo_cmp},
    }
