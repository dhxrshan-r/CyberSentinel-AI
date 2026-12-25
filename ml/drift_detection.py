"""Subphase 7.2: Population Stability Index (PSI) and feature distribution drift detector."""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np


def compute_feature_reference_stats(X: np.ndarray, feature_names: List[str], n_bins: int = 10) -> Dict[str, Any]:
    """Compute reference bin distributions and summary statistics from training benign data."""
    X_arr = np.asarray(X, dtype=np.float64)
    stats: Dict[str, Any] = {}
    max_cols = min(X_arr.shape[1], len(feature_names), 40)
    for j in range(max_cols):
        col = np.nan_to_num(X_arr[:, j], nan=0.0, posinf=0.0, neginf=0.0)
        edges = np.unique(np.quantile(col, np.linspace(0.0, 1.0, n_bins + 1)))
        if len(edges) < 3:
            hist_frac = [1.0]
            edges_list = [float(np.min(col)), float(np.max(col) + 1e-6)]
        else:
            cnts, _ = np.histogram(col, bins=edges)
            hist_frac = [round(float(max(c, 1) / max(np.sum(cnts), 1)), 6) for c in cnts]
            edges_list = [float(e) for e in edges]
        stats[feature_names[j]] = {
            "mean": round(float(np.mean(col)), 5),
            "std": round(float(max(np.std(col), 1e-5)), 5),
            "edges": edges_list,
            "ref_fractions": hist_frac,
        }
    return {"feature_count": max_cols, "features": stats}


def detect_feature_drift(
    X_batch: np.ndarray,
    feature_names: List[str],
    reference: Dict[str, Any],
    psi_warn: float = 0.2,
    psi_alert: float = 0.5,
) -> Dict[str, Any]:
    """Compute PSI and standardized mean shift for an incoming traffic batch."""
    X_arr = np.asarray(X_batch, dtype=np.float64)
    ref_map = reference.get("features", {})
    drifted: List[Dict[str, Any]] = []
    psi_values: List[float] = []

    for j, name in enumerate(feature_names[: X_arr.shape[1]]):
        if name not in ref_map:
            continue
        r = ref_map[name]
        edges = np.asarray(r["edges"], dtype=np.float64)
        ref_f = np.asarray(r["ref_fractions"], dtype=np.float64)
        col = np.nan_to_num(X_arr[:, j], nan=0.0, posinf=0.0, neginf=0.0)
        if len(edges) >= 3 and len(ref_f) == len(edges) - 1:
            cnts, _ = np.histogram(col, bins=edges)
            cur_f = np.maximum(cnts / max(len(col), 1), 1e-4)
            ref_safe = np.maximum(ref_f, 1e-4)
            psi = float(np.sum((cur_f - ref_safe) * np.log(cur_f / ref_safe)))
        else:
            psi = 0.0
        z_shift = abs(float(np.mean(col)) - float(r["mean"])) / max(float(r["std"]), 1e-4)
        psi_values.append(psi)
        if psi >= psi_warn:
            drifted.append({
                "feature": name,
                "psi": round(psi, 4),
                "z_mean_shift": round(z_shift, 3),
                "severity": "high" if psi >= psi_alert else "medium",
            })

    mean_psi = round(float(np.mean(psi_values)) if psi_values else 0.0, 4)
    max_psi = round(float(np.max(psi_values)) if psi_values else 0.0, 4)
    status = "drift_alert" if max_psi >= psi_alert else ("drift_warning" if max_psi >= psi_warn else "stable")
    return {
        "status": status,
        "sample_count": int(len(X_arr)),
        "mean_psi": mean_psi,
        "max_psi": max_psi,
        "drifted_feature_count": len(drifted),
        "top_drifted_features": sorted(drifted, key=lambda x: x["psi"], reverse=True)[:10],
    }
