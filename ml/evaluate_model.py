"""Evaluation metrics, FNR/FPR analysis, feature importance, and multi-criteria model selection."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def compute_binary_fpr_fnr(y_true_bin: np.ndarray, y_pred_bin: np.ndarray) -> Tuple[float, float]:
    """Compute False Positive Rate (FP / (FP + TN)) and False Negative Rate (FN / (FN + TP))."""
    cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1])
    tn, fp = int(cm[0, 0]), int(cm[0, 1])
    fn, tp = int(cm[1, 0]), int(cm[1, 1])
    fpr = round(float(fp / (fp + tn)), 6) if (fp + tn) > 0 else 0.0
    fnr = round(float(fn / (fn + tp)), 6) if (fn + tp) > 0 else 0.0
    return fpr, fnr


def extract_feature_importance(
    model: Any,
    feature_names: List[str],
    top_k: int = 15,
) -> List[Dict[str, Any]]:
    """Extract normalized feature importances from tree-based or linear models."""
    importances: np.ndarray | None = None
    if hasattr(model, "feature_importances_"):
        importances = np.asarray(model.feature_importances_, dtype=float)
    elif hasattr(model, "coef_"):
        coef = np.asarray(model.coef_, dtype=float)
        importances = np.mean(np.abs(coef), axis=0) if coef.ndim > 1 else np.abs(coef)

    if importances is None or len(importances) == 0:
        return []

    total = float(np.sum(importances)) or 1.0
    norm = importances / total
    pairs = sorted(zip(feature_names, norm), key=lambda x: x[1], reverse=True)[:top_k]
    return [{"feature": str(name), "importance": round(float(val), 5)} for name, val in pairs]


def compute_selection_score(metrics: Dict[str, Any]) -> float:
    """Multi-criteria SOC selection score balancing F1, low FPR, low FNR, and low inference latency."""
    f1_w = float(metrics.get("f1_weighted", 0.0))
    f1_m = float(metrics.get("f1_macro", 0.0))
    fpr = float(metrics.get("false_positive_rate", 1.0))
    fnr = float(metrics.get("false_negative_rate", 1.0))
    lat_ms = float(metrics.get("inference_latency_ms_per_sample", 10.0))
    latency_penalty = min(lat_ms / 100.0, 0.05)
    score = (0.50 * f1_w) + (0.30 * f1_m) - (1.50 * fpr) - (1.00 * fnr) - latency_penalty
    return round(float(score), 5)


def evaluate_supervised(
    model: Any,
    X_test: np.ndarray,
    y_test_enc: np.ndarray,
    class_names: List[str],
    benign_idx: int,
    feature_names: List[str] | None = None,
) -> Dict[str, Any]:
    """Evaluate a supervised multiclass classifier on held-out data."""
    t0 = time.perf_counter()
    y_pred = model.predict(X_test)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    latency_per_sample_ms = round(elapsed_ms / max(len(X_test), 1), 4)

    acc = float(accuracy_score(y_test_enc, y_pred))
    prec_w = float(precision_score(y_test_enc, y_pred, average="weighted", zero_division=0))
    rec_w = float(recall_score(y_test_enc, y_pred, average="weighted", zero_division=0))
    f1_w = float(f1_score(y_test_enc, y_pred, average="weighted", zero_division=0))
    f1_macro = float(f1_score(y_test_enc, y_pred, average="macro", zero_division=0))
    cm = confusion_matrix(y_test_enc, y_pred, labels=list(range(len(class_names)))).tolist()
    per_class = classification_report(
        y_test_enc,
        y_pred,
        labels=list(range(len(class_names))),
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )

    y_true_bin = (y_test_enc != benign_idx).astype(int)
    y_pred_bin = (y_pred != benign_idx).astype(int)
    fpr, fnr = compute_binary_fpr_fnr(y_true_bin, y_pred_bin)
    bin_cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).tolist()

    metrics = {
        "evaluation_scope": {
            "multiclass": "Evaluated over all normalized classes (accuracy, weighted/macro F1, multiclass confusion matrix).",
            "binary_attack_vs_benign": "Benign=0 vs any Attack class=1. FPR = FP / (FP + TN); FNR = FN / (FN + TP).",
        },
        "accuracy": round(acc, 5),
        "precision_weighted": round(prec_w, 5),
        "recall_weighted": round(rec_w, 5),
        "f1_weighted": round(f1_w, 5),
        "f1_macro": round(f1_macro, 5),
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "binary_confusion_matrix": bin_cm,
        "inference_latency_ms_total": round(elapsed_ms, 3),
        "inference_latency_ms_per_sample": latency_per_sample_ms,
        "class_names": class_names,
        "confusion_matrix": cm,
        "per_class_report": per_class,
        "feature_importance": extract_feature_importance(model, feature_names or []),
        "support": int(len(X_test)),
    }
    metrics["selection_score"] = compute_selection_score(metrics)
    return metrics


def evaluate_anomaly_detector(
    model: Any,
    X_test: np.ndarray,
    y_test_bin: np.ndarray,
) -> Dict[str, Any]:
    """Evaluate Isolation Forest (-1 anomaly -> 1, +1 normal -> 0) against binary labels."""
    t0 = time.perf_counter()
    raw_pred = model.predict(X_test)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    y_pred_bin = (raw_pred == -1).astype(int)

    acc = float(accuracy_score(y_test_bin, y_pred_bin))
    prec = float(precision_score(y_test_bin, y_pred_bin, zero_division=0))
    rec = float(recall_score(y_test_bin, y_pred_bin, zero_division=0))
    f1 = float(f1_score(y_test_bin, y_pred_bin, zero_division=0))
    cm = confusion_matrix(y_test_bin, y_pred_bin, labels=[0, 1]).tolist()
    fpr, fnr = compute_binary_fpr_fnr(y_test_bin, y_pred_bin)

    return {
        "accuracy": round(acc, 5),
        "precision": round(prec, 5),
        "recall": round(rec, 5),
        "f1_score": round(f1, 5),
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "inference_latency_ms_total": round(elapsed_ms, 3),
        "inference_latency_ms_per_sample": round(elapsed_ms / max(len(X_test), 1), 4),
        "confusion_matrix": cm,
        "support": int(len(X_test)),
    }
