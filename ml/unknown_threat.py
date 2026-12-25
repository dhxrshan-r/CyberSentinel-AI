"""Task 7: Layered Unknown-Threat Detection Engine (Supervised + Benign Anomaly/OOD + Rules + Uncertainty + Escalation)."""

from __future__ import annotations

import json
import math
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM

from ml.predict import (
    _align_features,
    _decode_labels,
    get_active_dataset_key,
    load_model_bundle,
    validate_input_schema,
)
from tools.registry import evaluate_detection_rules

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
PROCESSED_TRAIN_DIR = ROOT / "data" / "processed" / "training"

DetectionOutcome = Literal[
    "known_benign",
    "known_suspicious",
    "anomalous_unknown",
    "insufficient_features",
    "unsupported_schema",
    "uncertain_prediction",
]


def _robust_mad_fit(X_benign: np.ndarray, q_percentile: float = 97.5) -> Dict[str, Any]:
    """Fit median + MAD robust distance envelope strictly on Benign reference data."""
    med = np.median(X_benign, axis=0)
    mad = np.median(np.abs(X_benign - med), axis=0)
    # Guard constant features with tiny scale floor
    scale = np.where(mad > 1e-4, 1.4826 * mad, np.maximum(np.std(X_benign, axis=0), 0.25))
    dists = _robust_mad_score(X_benign, med, scale)
    thresh = float(np.percentile(dists, q_percentile))
    return {"median": med, "scale": scale, "threshold": max(thresh, 1.5)}


def _robust_mad_score(X: np.ndarray, med: np.ndarray, scale: np.ndarray) -> np.ndarray:
    z = np.clip(np.abs(X - med) / scale, 0.0, 25.0)
    return np.sqrt(np.mean(z ** 2, axis=1))


def _fit_temperature_calibration(probs_val: np.ndarray, y_val_bin: np.ndarray) -> float:
    """Fit scalar temperature scaling T on validation set NLL (never on held-out test set)."""
    if len(probs_val) == 0 or len(np.unique(y_val_bin)) < 2:
        return 1.0
    best_t = 1.0
    best_nll = 1e9
    eps = 1e-7
    attack_p = np.clip(1.0 - probs_val[:, 0], eps, 1.0 - eps)
    logits = np.log(attack_p / (1.0 - attack_p))
    for t in (0.75, 1.0, 1.25, 1.5, 2.0, 2.5):
        cal_p = np.clip(1.0 / (1.0 + np.exp(-logits / t)), eps, 1.0 - eps)
        nll = float(-np.mean(y_val_bin * np.log(cal_p) + (1 - y_val_bin) * np.log(1 - cal_p)))
        if nll < best_nll:
            best_nll = nll
            best_t = t
    return float(best_t)


def fit_unknown_threat_reference(
    X_train: np.ndarray,
    y_train_bin: np.ndarray,
    X_val: Optional[np.ndarray] = None,
    y_val_bin: Optional[np.ndarray] = None,
    clf: Optional[Any] = None,
    benign_idx: int = 0,
    benign_quantile: float = 0.03,
) -> Dict[str, Any]:
    """Fit benign-only Isolation Forest, Robust MAD distance, and lightweight One-Class SVM + val thresholds."""
    benign_mask = y_train_bin == 0
    X_ben = X_train[benign_mask] if int(benign_mask.sum()) >= 50 else X_train

    iso = IsolationForest(
        n_estimators=150,
        contamination=0.025,
        max_samples=min(len(X_ben), 8000),
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_ben)

    # Lightweight One-Class SVM on bounded benign subsample for CPU friendliness
    rng = np.random.default_rng(42)
    oc_sub = X_ben if len(X_ben) <= 2500 else X_ben[rng.choice(len(X_ben), size=2500, replace=False)]
    ocsvm = OneClassSVM(kernel="rbf", nu=0.025, gamma="scale")
    ocsvm.fit(oc_sub)

    mad_stats = _robust_mad_fit(X_ben, q_percentile=97.5)

    # Calibrate anomaly score threshold & temperature strictly on validation/benign reference (never test!)
    if_val_src = X_val[y_val_bin == 0] if (X_val is not None and y_val_bin is not None and int((y_val_bin == 0).sum()) >= 30) else X_ben
    if_scores_ben = iso.decision_function(if_val_src)
    if_threshold = float(np.quantile(if_scores_ben, benign_quantile))

    temperature = 1.0
    if clf is not None and hasattr(clf, "predict_proba") and X_val is not None and y_val_bin is not None:
        probs_val = clf.predict_proba(X_val)
        # reorder col 0 to benign_idx
        ben_col = probs_val[:, benign_idx : benign_idx + 1]
        other_max = np.max(np.delete(probs_val, benign_idx, axis=1), axis=1, keepdims=True) if probs_val.shape[1] > 1 else 1.0 - ben_col
        temperature = _fit_temperature_calibration(np.hstack([ben_col, other_max]), y_val_bin)

    return {
        "iso_forest": iso,
        "ocsvm": ocsvm,
        "mad_stats": mad_stats,
        "if_threshold": if_threshold,
        "temperature": temperature,
        "benign_train_rows": int(len(X_ben)),
    }


def score_unknown_threat_layers(
    X: np.ndarray,
    clf: Any,
    class_names: List[str],
    benign_idx: int,
    ref_bundle: Dict[str, Any],
    uncertainty_conf_thresh: float = 0.72,
    entropy_thresh: float = 0.55,
) -> List[Dict[str, Any]]:
    """Run L1 (XGBoost) + L2 (Benign IF/MAD/OCSVM) + L4 (OOD & entropy uncertainty) on transformed matrix X."""
    n = len(X)
    pred_idx = clf.predict(X)
    probs = clf.predict_proba(X) if hasattr(clf, "predict_proba") else None

    iso = ref_bundle["iso_forest"]
    ocsvm = ref_bundle.get("ocsvm")
    mad = ref_bundle["mad_stats"]
    if_thresh = float(ref_bundle.get("if_threshold", 0.0))
    temp = float(ref_bundle.get("temperature", 1.0))

    if_scores = iso.decision_function(X)
    mad_dists = _robust_mad_score(X, mad["median"], mad["scale"])
    mad_thresh = float(mad["threshold"])
    oc_preds = ocsvm.predict(X) if ocsvm is not None else np.ones(n, dtype=int)

    k_classes = max(len(class_names), 2)
    max_ent = math.log(k_classes)
    results: List[Dict[str, Any]] = []

    for i in range(n):
        idx_i = int(pred_idx[i])
        sup_label = str(class_names[idx_i]) if idx_i < len(class_names) else f"Class_{idx_i}"
        sup_is_attack = idx_i != benign_idx

        raw_conf = float(np.max(probs[i])) if probs is not None else 0.5
        if probs is not None:
            p_vec = np.clip(probs[i], 1e-7, 1.0)
            # Temperature-scaled benign vs attack confidence
            logits = np.log(p_vec) / max(temp, 0.5)
            cal_probs = np.exp(logits - np.max(logits))
            cal_probs = cal_probs / np.sum(cal_probs)
            cal_conf = float(np.max(cal_probs))
            sorted_p = np.sort(cal_probs)[::-1]
            margin = float(sorted_p[0] - sorted_p[1]) if len(sorted_p) > 1 else float(sorted_p[0])
            ent_norm = float(-np.sum(cal_probs * np.log(np.clip(cal_probs, 1e-9, 1.0))) / max_ent)
        else:
            cal_conf = raw_conf
            margin = 0.0
            ent_norm = 1.0

        if_sc = float(if_scores[i])
        mad_d = float(mad_dists[i])
        if_flag = if_sc < if_thresh
        mad_flag = mad_d > mad_thresh
        oc_flag = int(oc_preds[i]) == -1
        anomaly_votes = int(if_flag) + int(mad_flag) + int(oc_flag)
        # OOD triggered when at least 2 benign-reference detectors agree OR severe MAD outlier (> 1.4x threshold)
        ood_flag = (anomaly_votes >= 2) or (mad_d > mad_thresh * 1.4)
        uncertain_flag = (cal_conf < uncertainty_conf_thresh) or (ent_norm > entropy_thresh) or (margin < 0.25)

        if sup_is_attack and not uncertain_flag:
            outcome: DetectionOutcome = "known_suspicious"
            reported_label: Optional[str] = sup_label
            escalate = True
            reason = f"Supervised classifier predicted known threat '{sup_label}' (calibrated_conf={cal_conf:.3f})."
        elif ood_flag:
            # Critical Task 7 rule: never classify OOD/anomalous event as benign or invent an attack family label
            outcome = "anomalous_unknown"
            reported_label = None
            escalate = True
            reason = (
                f"Benign-reference OOD anomaly triggered (votes={anomaly_votes}/3: IF={if_flag}, MAD={mad_d:.2f}>{mad_thresh:.2f}, "
                f"OCSVM={oc_flag}); supervised model predicted '{sup_label}' (not trusted as benign under OOD)."
            )
        elif sup_is_attack:
            outcome = "uncertain_prediction"
            reported_label = None
            escalate = True
            reason = f"Low-confidence/high-entropy threat prediction near boundary (raw='{sup_label}', conf={cal_conf:.3f}, entropy={ent_norm:.3f})."
        elif uncertain_flag:
            outcome = "uncertain_prediction"
            reported_label = None
            escalate = True
            reason = f"Uncertain Benign classification (conf={cal_conf:.3f}, entropy={ent_norm:.3f}, margin={margin:.3f}); escalated for review."
        else:
            outcome = "known_benign"
            reported_label = "Benign"
            escalate = False
            reason = f"Consistent Benign classification inside reference envelope (conf={cal_conf:.3f}, MAD={mad_d:.2f})."

        results.append(
            {
                "record_index": i,
                "outcome": outcome,
                "predicted_family": reported_label,
                "supervised_raw_label": sup_label,
                "raw_confidence": round(raw_conf, 4),
                "calibrated_confidence": round(cal_conf, 4),
                "confidence_is_calibrated": probs is not None,
                "entropy_normalized": round(ent_norm, 4),
                "decision_margin": round(margin, 4),
                "if_score": round(if_sc, 5),
                "if_anomaly": bool(if_flag),
                "mad_distance": round(mad_d, 4),
                "mad_ood": bool(mad_flag),
                "ocsvm_outlier": bool(oc_flag),
                "anomaly_votes": anomaly_votes,
                "escalate_to_agent": escalate,
                "reason": reason,
            }
        )
    return results


@lru_cache(maxsize=4)
def get_or_build_unknown_reference(dataset_key: str) -> Optional[Dict[str, Any]]:
    """Load or build benign-reference unknown-threat bundle from training/val splits (never test!)."""
    bundle_path = MODELS_DIR / dataset_key / "unknown_threat_ref.joblib"
    if bundle_path.exists():
        return joblib.load(bundle_path)

    ds_train_dir = PROCESSED_TRAIN_DIR / dataset_key
    if not (ds_train_dir / "train.parquet").exists():
        return None

    ml_bundle = load_model_bundle(dataset_key)
    schema = ml_bundle["schema"]
    feature_cols = schema["feature_cols"]
    class_names = schema.get("class_names", ["Benign"])
    benign_idx = class_names.index("Benign") if "Benign" in class_names else 0

    train_df = pd.read_parquet(ds_train_dir / "train.parquet")
    val_df = pd.read_parquet(ds_train_dir / "val.parquet") if (ds_train_dir / "val.parquet").exists() else None
    pre = ml_bundle["preprocessor"]
    X_train = np.asarray(pre.transform(train_df[feature_cols]), dtype=np.float32)
    y_train_bin = train_df["binary_label"].astype(int).to_numpy()

    X_val = np.asarray(pre.transform(val_df[feature_cols]), dtype=np.float32) if val_df is not None else None
    y_val_bin = val_df["binary_label"].astype(int).to_numpy() if val_df is not None else None

    ref = fit_unknown_threat_reference(
        X_train=X_train,
        y_train_bin=y_train_bin,
        X_val=X_val,
        y_val_bin=y_val_bin,
        clf=ml_bundle["classifier"],
        benign_idx=benign_idx,
    )
    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(ref, bundle_path)
    return ref


def assess_events_layered(
    *,
    flow_records: Optional[List[Dict[str, Any]]] = None,
    system_events: Optional[List[Dict[str, Any]]] = None,
    dataset_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Unified 5-layer threat + unknown-anomaly + rule assessment returning explicit outcomes."""
    t0 = time.perf_counter()
    sys_evs = system_events or []
    failed_cnt = sum(1 for e in sys_evs if e.get("event") in {"login_failed", "http_auth_failure"})
    ok_cnt = sum(1 for e in sys_evs if e.get("event") == "login_success")
    sens_cnt = sum(1 for e in sys_evs if e.get("event") == "sensitive_access")
    mal_cnt = sum(1 for e in sys_evs if e.get("event") == "malware_alert")
    tot_bytes = sum(int(e.get("bytes", 0) or 0) for e in sys_evs)
    rule_eval = evaluate_detection_rules(
        events=sys_evs,
        failed_logins=failed_cnt,
        successful_logins=ok_cnt,
        sensitive_access_count=sens_cnt,
        malware_alerts=mal_cnt,
        total_bytes=tot_bytes,
    )
    rules_triggered = list(rule_eval.rule_based_findings)
    if not rules_triggered and sens_cnt > 0:
        rules_triggered.append({"rule": "sensitive_access_trigger", "matched": True, "evidence": f"{sens_cnt} sensitive_access event(s)"})

    # Handle pure system-log events without tabular network flow features
    if not flow_records:
        outcome: DetectionOutcome = "known_suspicious" if rules_triggered else "known_benign"
        return {
            "layer_summary": {
                "l1_supervised": "not_applicable_system_log_domain",
                "l2_benign_anomaly": "not_applicable_system_log_domain",
                "l3_rules_triggered": len(rules_triggered),
                "l4_ood_uncertainty": "not_applicable_system_log_domain",
                "l5_escalate_to_agent": bool(rules_triggered),
            },
            "overall_outcome": outcome,
            "escalate_to_agent": bool(rules_triggered),
            "rule_findings": rules_triggered,
            "predictions": [],
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    key = dataset_key or get_active_dataset_key()
    if not key:
        return {
            "overall_outcome": "unsupported_schema",
            "escalate_to_agent": True,
            "rule_findings": rules_triggered,
            "predictions": [],
            "reason": "No trained tabular flow model available.",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    bundle = load_model_bundle(key)
    schema = bundle["schema"]
    chk = validate_input_schema(flow_records, schema, min_overlap=3)
    if not chk["compatible"]:
        return {
            "overall_outcome": "unsupported_schema",
            "escalate_to_agent": True,
            "schema_validation": chk,
            "rule_findings": rules_triggered,
            "predictions": [],
            "reason": f"Unsupported flow schema (matched {chk['matched_count']} of {chk['expected_count']} features).",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    # Verify numeric values actually contain non-missing flow signals
    populated_numeric = sum(
        1
        for r in flow_records
        for k, v in r.items()
        if str(k).strip().lower().replace(" ", "_") in set(schema.get("numeric_cols", [])) and v is not None
    )
    if populated_numeric < 3 * len(flow_records):
        return {
            "overall_outcome": "insufficient_features",
            "escalate_to_agent": True,
            "schema_validation": chk,
            "rule_findings": rules_triggered,
            "predictions": [],
            "reason": f"Insufficient numeric flow features ({populated_numeric} populated across {len(flow_records)} records).",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    df = _align_features(flow_records, schema)
    X = np.asarray(bundle["preprocessor"].transform(df), dtype=np.float32)
    class_names = schema.get("class_names", ["Benign"])
    benign_idx = class_names.index("Benign") if "Benign" in class_names else 0
    ref = get_or_build_unknown_reference(key)
    if ref is None:
        return {
            "overall_outcome": "uncertain_prediction",
            "escalate_to_agent": True,
            "rule_findings": rules_triggered,
            "predictions": [],
            "reason": "Benign OOD reference bundle unavailable.",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    preds = score_unknown_threat_layers(X, bundle["classifier"], class_names, benign_idx, ref)
    outcomes = [p["outcome"] for p in preds]
    if "known_suspicious" in outcomes or rules_triggered:
        overall: DetectionOutcome = "known_suspicious"
    elif "anomalous_unknown" in outcomes:
        overall = "anomalous_unknown"
    elif "uncertain_prediction" in outcomes:
        overall = "uncertain_prediction"
    else:
        overall = "known_benign"

    return {
        "model_dataset": key,
        "overall_outcome": overall,
        "escalate_to_agent": overall != "known_benign",
        "rule_findings": rules_triggered,
        "predictions": preds,
        "layer_summary": {
            "l1_supervised_model": schema.get("best_model_name", "xgboost"),
            "l2_benign_anomaly": "IsolationForest + RobustMAD + OneClassSVM",
            "l3_rules_triggered": len(rules_triggered),
            "l4_unknown_anomalies": sum(1 for o in outcomes if o == "anomalous_unknown"),
            "l4_uncertain": sum(1 for o in outcomes if o == "uncertain_prediction"),
            "l5_escalate_to_agent": overall != "known_benign",
        },
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
