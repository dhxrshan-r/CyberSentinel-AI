"""Subphase 7.2: Enhanced 5-layer unknown-threat detection with LOF, IF, OCSVM, Robust MAD, uncertainty & fixed-FPR calibration."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import auc, precision_recall_curve, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler
from sklearn.svm import OneClassSVM

from ml.unknown_threat import _robust_mad_fit, _robust_mad_score


def fit_benign_novelty_ensemble(
    X_train: np.ndarray,
    y_train_bin: np.ndarray,
    X_val: Optional[np.ndarray] = None,
    y_val_bin: Optional[np.ndarray] = None,
    max_benign_fit: int = 8000,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Fit benign-only IsolationForest, LocalOutlierFactor(novelty=True), OneClassSVM, and Robust MAD on robust-scaled features."""
    ben_mask = np.asarray(y_train_bin, dtype=int) == 0
    X_ben = np.asarray(X_train[ben_mask] if int(ben_mask.sum()) >= 50 else X_train, dtype=np.float32)

    scaler = RobustScaler(quantile_range=(10.0, 90.0))
    X_ben_scaled = np.clip(scaler.fit_transform(X_ben), -25.0, 25.0)

    rng = np.random.default_rng(random_state)
    sub_idx = np.arange(len(X_ben_scaled)) if len(X_ben_scaled) <= max_benign_fit else rng.choice(len(X_ben_scaled), size=max_benign_fit, replace=False)
    X_sub = X_ben_scaled[sub_idx]

    iso = IsolationForest(
        n_estimators=180,
        contamination=0.03,
        max_samples=min(len(X_sub), 4096),
        random_state=random_state,
        n_jobs=-1,
    )
    iso.fit(X_sub)

    lof_sub = X_sub if len(X_sub) <= 3000 else X_sub[:3000]
    lof = LocalOutlierFactor(n_neighbors=20, novelty=True, contamination=0.03, n_jobs=-1)
    lof.fit(lof_sub)

    oc_sub = X_sub if len(X_sub) <= 2500 else X_sub[:2500]
    ocsvm = OneClassSVM(kernel="rbf", nu=0.03, gamma="scale")
    ocsvm.fit(oc_sub)

    mad_stats = _robust_mad_fit(X_sub, q_percentile=95.0)

    # Validation benign reference strictly for threshold tuning (never tune on test!)
    if X_val is not None and y_val_bin is not None and int((np.asarray(y_val_bin) == 0).sum()) >= 30:
        X_val_ben = np.clip(scaler.transform(X_val[np.asarray(y_val_bin) == 0]), -25.0, 25.0)
    else:
        X_val_ben = X_sub

    val_scores = compute_anomaly_score_vector(X_val_ben, {"scaler": scaler, "iso": iso, "lof": lof, "ocsvm": ocsvm, "mad": mad_stats}, already_scaled=True)
    # Normalization baseline from validation benign quantile stats
    ref_med = float(np.median(val_scores["combined_raw"]))
    ref_std = float(max(np.std(val_scores["combined_raw"]), 1e-4))

    fpr_thresholds = {
        "fpr_1pct": float(np.quantile(val_scores["combined_raw"], 0.99)),
        "fpr_5pct": float(np.quantile(val_scores["combined_raw"], 0.95)),
        "fpr_10pct": float(np.quantile(val_scores["combined_raw"], 0.90)),
    }

    return {
        "scaler": scaler,
        "iso": iso,
        "lof": lof,
        "ocsvm": ocsvm,
        "mad": mad_stats,
        "ref_median": ref_med,
        "ref_std": ref_std,
        "fpr_thresholds": fpr_thresholds,
        "benign_fit_rows": int(len(X_sub)),
        "val_benign_rows": int(len(X_val_ben)),
    }


def compute_anomaly_score_vector(
    X: np.ndarray,
    ensemble: Dict[str, Any],
    already_scaled: bool = False,
) -> Dict[str, np.ndarray]:
    """Compute continuous novelty/anomaly scores where higher = more anomalous."""
    Xs = np.asarray(X, dtype=np.float32) if already_scaled else np.clip(ensemble["scaler"].transform(np.asarray(X, dtype=np.float32)), -25.0, 25.0)

    if_anom = -ensemble["iso"].decision_function(Xs)
    lof_anom = np.clip(-ensemble["lof"].decision_function(Xs), -5.0, 25.0)
    oc_anom = np.clip(-ensemble["ocsvm"].decision_function(Xs), -10.0, 25.0)
    mad_dist = _robust_mad_score(Xs, ensemble["mad"]["median"], ensemble["mad"]["scale"])

    # Normalize components monotonically into bounded range before rank/mean combination
    combined_raw = (
        0.35 * np.tanh(if_anom * 3.0)
        + 0.25 * np.tanh(lof_anom * 0.5)
        + 0.20 * np.tanh(oc_anom * 0.25)
        + 0.20 * np.tanh((mad_dist - 1.5) * 0.4)
    )
    return {
        "if_anom": if_anom,
        "lof_anom": lof_anom,
        "oc_anom": oc_anom,
        "mad_dist": mad_dist,
        "combined_raw": combined_raw,
    }


def compute_uncertainty_signals(probs: np.ndarray) -> Dict[str, np.ndarray]:
    """Compute max_prob, normalized Shannon entropy, and top-2 probability margin."""
    p = np.clip(np.asarray(probs, dtype=np.float64), 1e-8, 1.0)
    max_p = np.max(p, axis=1)
    k = p.shape[1]
    max_ent = math.log(max(k, 2))
    entropy = -np.sum(p * np.log(p), axis=1) / max_ent
    sorted_p = np.sort(p, axis=1)
    margin = sorted_p[:, -1] - sorted_p[:, -2] if k >= 2 else sorted_p[:, -1]
    return {"max_prob": max_p, "entropy": entropy, "top2_margin": margin}


def evaluate_unknown_detection_at_fixed_fpr(
    y_test_bin: np.ndarray,
    supervised_attack_prob: np.ndarray,
    anomaly_raw: np.ndarray,
    uncertainty: Dict[str, np.ndarray],
    fpr_thresholds: Dict[str, float],
    unseen_mask: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """Evaluate combined supervised + anomaly unknown-threat recall at 1%, 5%, 10% validation-tuned benign FPR."""
    y_bin = np.asarray(y_test_bin, dtype=int)
    ben_mask = y_bin == 0
    atk_mask = y_bin == 1
    target_unk_mask = np.asarray(unseen_mask, dtype=bool) if unseen_mask is not None else atk_mask
    if int(target_unk_mask.sum()) == 0:
        target_unk_mask = atk_mask

    # Combined score respects supervised positive alert + anomaly + uncertainty boost
    unc_boost = 0.10 * np.clip(uncertainty["entropy"], 0.0, 1.0)
    combined_score = np.maximum(supervised_attack_prob, 0.5 * (anomaly_raw + 1.0) + unc_boost)

    fixed_points: Dict[str, Any] = {}
    for label, thr in fpr_thresholds.items():
        flagged_anom = anomaly_raw >= thr
        flagged_sup = supervised_attack_prob >= 0.50
        flagged_unc = (uncertainty["max_prob"] < 0.70) & (uncertainty["top2_margin"] < 0.35)
        flagged_any = flagged_sup | flagged_anom | flagged_unc

        ben_fpr = float(np.mean(flagged_any[ben_mask])) if int(ben_mask.sum()) > 0 else 0.0
        anom_only_fpr = float(np.mean(flagged_anom[ben_mask])) if int(ben_mask.sum()) > 0 else 0.0
        all_atk_rec = float(np.mean(flagged_any[atk_mask])) if int(atk_mask.sum()) > 0 else 0.0
        unk_rec = float(np.mean(flagged_any[target_unk_mask])) if int(target_unk_mask.sum()) > 0 else 0.0
        anom_only_unk_rec = float(np.mean(flagged_anom[target_unk_mask])) if int(target_unk_mask.sum()) > 0 else 0.0

        fixed_points[label] = {
            "val_threshold": round(float(thr), 5),
            "measured_benign_fpr": round(ben_fpr, 5),
            "anomaly_only_benign_fpr": round(anom_only_fpr, 5),
            "all_attack_recall": round(all_atk_rec, 5),
            "unknown_threat_recall": round(unk_rec, 5),
            "anomaly_only_unknown_recall": round(anom_only_unk_rec, 5),
            "fnr": round(1.0 - all_atk_rec, 5),
        }

    # Curve metrics across continuous combined anomaly/supervised score
    roc_auc = None
    pr_auc = None
    curve_points: List[Dict[str, float]] = []
    if len(np.unique(y_bin)) == 2:
        roc_auc = round(float(roc_auc_score(y_bin, anomaly_raw)), 5)
        prec_c, rec_c, _ = precision_recall_curve(y_bin, anomaly_raw)
        pr_auc = round(float(auc(rec_c, prec_c)), 5)
        for q in (0.995, 0.99, 0.97, 0.95, 0.92, 0.90, 0.85, 0.80):
            t_q = float(np.quantile(anomaly_raw[ben_mask], q)) if int(ben_mask.sum()) > 0 else 0.0
            fpr_q = float(np.mean(anomaly_raw[ben_mask] >= t_q)) if int(ben_mask.sum()) > 0 else 0.0
            rec_q = float(np.mean(anomaly_raw[target_unk_mask] >= t_q)) if int(target_unk_mask.sum()) > 0 else 0.0
            curve_points.append({"fpr": round(fpr_q, 4), "unknown_recall": round(rec_q, 4)})

    return {
        "fixed_fpr_operating_points": fixed_points,
        "anomaly_roc_auc": roc_auc,
        "anomaly_pr_auc": pr_auc,
        "recall_vs_fpr_curve": curve_points,
        "category_counts": {
            "benign": int(np.sum((~ (supervised_attack_prob >= 0.50)) & (~ (anomaly_raw >= fpr_thresholds["fpr_5pct"])) & (uncertainty["max_prob"] >= 0.70))),
            "known_threat": int(np.sum(supervised_attack_prob >= 0.50)),
            "anomalous_unknown": int(np.sum((~ (supervised_attack_prob >= 0.50)) & (anomaly_raw >= fpr_thresholds["fpr_5pct"]))),
            "uncertain_prediction": int(np.sum((~ (supervised_attack_prob >= 0.50)) & (~ (anomaly_raw >= fpr_thresholds["fpr_5pct"])) & (uncertainty["max_prob"] < 0.70))),
            "unsupported_schema": 0,
        },
        "combined_score_summary": {
            "mean": round(float(np.mean(combined_score)), 5),
            "p95": round(float(np.quantile(combined_score, 0.95)), 5),
        },
    }
