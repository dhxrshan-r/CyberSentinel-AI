"""Subphase 7.2: Leakage-free probability calibration (Sigmoid & Isotonic) and calibration metrics."""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import brier_score_loss, log_loss


def expected_calibration_error(y_true_bin: np.ndarray, prob_pos: np.ndarray, n_bins: int = 10) -> Dict[str, Any]:
    """Compute ECE and reliability curve bins on held-out binary labels."""
    y = np.asarray(y_true_bin, dtype=int)
    p = np.clip(np.asarray(prob_pos, dtype=np.float64), 0.0, 1.0)
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    reliability_bins: List[Dict[str, Any]] = []
    n = max(len(y), 1)
    for b in range(n_bins):
        lo, hi = bins[b], bins[b + 1]
        if b == n_bins - 1:
            mask = (p >= lo) & (p <= hi)
        else:
            mask = (p >= lo) & (p < hi)
        cnt = int(mask.sum())
        if cnt == 0:
            continue
        acc = float(np.mean(y[mask]))
        conf = float(np.mean(p[mask]))
        ece += (cnt / n) * abs(acc - conf)
        reliability_bins.append({
            "bin_range": [round(float(lo), 2), round(float(hi), 2)],
            "count": cnt,
            "mean_confidence": round(conf, 4),
            "empirical_positive_rate": round(acc, 4),
        })
    return {"ece": round(float(ece), 5), "bins": reliability_bins}


def evaluate_binary_calibration(y_true_bin: np.ndarray, prob_attack: np.ndarray) -> Dict[str, Any]:
    y = np.asarray(y_true_bin, dtype=int)
    p = np.clip(np.asarray(prob_attack, dtype=np.float64), 1e-6, 1.0 - 1e-6)
    brier = float(brier_score_loss(y, p))
    ll = float(log_loss(y, p, labels=[0, 1]))
    ece_info = expected_calibration_error(y, p, n_bins=10)
    return {
        "brier_score": round(brier, 5),
        "log_loss": round(ll, 5),
        "ece": ece_info["ece"],
        "reliability_bins": ece_info["bins"],
    }


def fit_calibrated_classifier(
    base_estimator: Any,
    X_cal: np.ndarray,
    y_cal: np.ndarray,
    method: str = "sigmoid",
) -> Any:
    """Fit post-hoc Sigmoid or Isotonic calibration strictly on calibration partition (never test)."""
    if method not in {"sigmoid", "isotonic"}:
        raise ValueError(f"Unsupported calibration method: {method}")
    cal = CalibratedClassifierCV(FrozenEstimator(base_estimator), method=method)
    cal.fit(X_cal, y_cal)
    return cal


def attack_probability_from_probs(probs: np.ndarray, benign_idx: int) -> np.ndarray:
    """Convert multiclass probabilities into P(Attack) = 1 - P(Benign)."""
    probs = np.asarray(probs, dtype=np.float64)
    if probs.ndim != 2 or probs.shape[1] <= benign_idx:
        return np.zeros(len(probs), dtype=np.float64)
    return np.clip(1.0 - probs[:, benign_idx], 0.0, 1.0)
