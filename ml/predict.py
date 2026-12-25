"""Validated ML model inference engine with schema compatibility checking and artifact loading."""

from __future__ import annotations

import json
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"


def clear_model_cache() -> None:
    load_model_bundle.cache_clear()


@lru_cache(maxsize=6)
def load_model_bundle(dataset_key: str) -> Dict[str, Any]:
    """Load dataset-specific or canonical trained model bundle from models/."""
    ds_dir = MODELS_DIR / dataset_key
    if (ds_dir / "threat_classifier.joblib").exists():
        clf_path = ds_dir / "threat_classifier.joblib"
        if_path = ds_dir / "anomaly_detector.joblib"
        prep_path = ds_dir / "preprocessing_pipeline.joblib"
        schema_path = ds_dir / "feature_schema.json"
        label_path = ds_dir / "label_mapping.json"
        meta_path = ds_dir / "model_metadata.json"
    elif (MODELS_DIR / f"{dataset_key}_best_classifier.joblib").exists():
        clf_path = MODELS_DIR / f"{dataset_key}_best_classifier.joblib"
        if_path = MODELS_DIR / f"{dataset_key}_isolation_forest.joblib"
        prep_path = MODELS_DIR / f"{dataset_key}_preprocessor.joblib"
        schema_path = MODELS_DIR / f"{dataset_key}_feature_schema.json"
        label_path = MODELS_DIR / "label_mapping.json"
        meta_path = MODELS_DIR / "model_metadata.json"
    elif (MODELS_DIR / "threat_classifier.joblib").exists():
        clf_path = MODELS_DIR / "threat_classifier.joblib"
        if_path = MODELS_DIR / "anomaly_detector.joblib"
        prep_path = MODELS_DIR / "preprocessing_pipeline.joblib"
        schema_path = MODELS_DIR / "feature_schema.json"
        label_path = MODELS_DIR / "label_mapping.json"
        meta_path = MODELS_DIR / "model_metadata.json"
    else:
        raise FileNotFoundError(f"Trained model artifacts for '{dataset_key}' not found in {MODELS_DIR}")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    label_mapping = json.loads(label_path.read_text(encoding="utf-8")) if label_path.exists() else {}
    metadata = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    le_path = MODELS_DIR / f"{dataset_key}_label_encoder.joblib"

    return {
        "classifier": joblib.load(clf_path),
        "isolation_forest": joblib.load(if_path) if if_path.exists() else None,
        "preprocessor": joblib.load(prep_path),
        "label_encoder": joblib.load(le_path) if le_path.exists() else None,
        "label_mapping": label_mapping,
        "metadata": metadata,
        "schema": schema,
    }


def get_active_dataset_key() -> Optional[str]:
    metrics_path = MODELS_DIR / "training_metrics.json"
    if metrics_path.exists():
        try:
            data = json.loads(metrics_path.read_text(encoding="utf-8"))
            ds = data.get("active_dataset")
            if ds and ((MODELS_DIR / ds / "threat_classifier.joblib").exists() or (MODELS_DIR / f"{ds}_best_classifier.joblib").exists()):
                return ds
        except Exception:
            pass
    if (MODELS_DIR / "feature_schema.json").exists():
        try:
            return json.loads((MODELS_DIR / "feature_schema.json").read_text(encoding="utf-8")).get("dataset")
        except Exception:
            pass
    for p in sorted(MODELS_DIR.glob("*_best_classifier.joblib")):
        return p.name.replace("_best_classifier.joblib", "")
    return None


def list_available_models() -> List[str]:
    keys = [p.name for p in sorted(MODELS_DIR.iterdir()) if p.is_dir() and (p / "threat_classifier.joblib").exists()]
    if not keys:
        active = get_active_dataset_key()
        if active:
            keys.append(active)
    return keys


def validate_input_schema(records: List[Dict[str, Any]], schema: Dict[str, Any], min_overlap: int = 3) -> Dict[str, Any]:
    """Check whether incoming records share enough valid features with the target model schema."""
    expected = set(schema.get("feature_cols", []))
    provided_keys = {str(k).strip().lower().replace(" ", "_") for r in records for k in r.keys()}
    matched = sorted(expected.intersection(provided_keys))
    unknown = sorted(provided_keys - expected)
    missing = sorted(expected - provided_keys)
    compatible = len(matched) >= min(min_overlap, len(expected))
    return {
        "compatible": compatible,
        "matched_count": len(matched),
        "expected_count": len(expected),
        "matched_features": matched[:20],
        "unknown_features": unknown[:20],
        "missing_count": len(missing),
    }


def _align_features(records: List[Dict[str, Any]], schema: Dict[str, Any]) -> pd.DataFrame:
    feature_cols: List[str] = schema["feature_cols"]
    cat_cols = set(schema.get("categorical_cols", []))
    rows: List[Dict[str, Any]] = []
    for rec in records:
        norm_rec = {str(k).strip().lower().replace(" ", "_"): v for k, v in rec.items()}
        aligned: Dict[str, Any] = {}
        for col in feature_cols:
            if col in norm_rec:
                aligned[col] = norm_rec[col]
            else:
                aligned[col] = "missing" if col in cat_cols else np.nan
        rows.append(aligned)
    df = pd.DataFrame(rows, columns=feature_cols)
    for col in feature_cols:
        if col in cat_cols:
            df[col] = df[col].astype(str)
        else:
            df[col] = pd.to_numeric(df[col], errors="coerce")
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    return df


def _decode_labels(pred_idx: np.ndarray, bundle: Dict[str, Any]) -> List[str]:
    le = bundle.get("label_encoder")
    if le is not None:
        return [str(x) for x in le.inverse_transform(pred_idx)]
    idx_map = bundle.get("label_mapping", {}).get("index_to_label", {})
    if idx_map:
        return [str(idx_map.get(str(int(i)), f"Class_{int(i)}")) for i in pred_idx]
    class_names = bundle.get("schema", {}).get("class_names", [])
    return [str(class_names[int(i)]) if int(i) < len(class_names) else f"Class_{int(i)}" for i in pred_idx]


def predict_network_traffic(
    records: List[Dict[str, Any]],
    dataset_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate schema and run supervised classification + Isolation Forest anomaly scoring."""
    if not records:
        raise ValueError("At least one network flow record is required for prediction.")

    key = dataset_key or get_active_dataset_key()
    if not key:
        raise RuntimeError("No trained ML model available. Run `python -m ml.train_model --profile sample` first.")

    bundle = load_model_bundle(key)
    schema = bundle["schema"]
    schema_check = validate_input_schema(records, schema)
    if not schema_check["compatible"]:
        return {
            "model_dataset": key,
            "model_name": schema.get("best_model_name", "unknown"),
            "model_version": schema.get("model_version", ""),
            "unsupported_schema": True,
            "schema_validation": schema_check,
            "error": (
                f"Unsupported input schema for model '{key}': matched only "
                f"{schema_check['matched_count']} of {schema_check['expected_count']} features "
                f"(unknown: {schema_check['unknown_features'][:6]})."
            ),
            "record_count": len(records),
            "malicious_count": 0,
            "anomaly_count": 0,
            "inference_latency_ms": 0.0,
            "predictions": [],
        }

    df = _align_features(records, schema)
    t0 = time.perf_counter()
    X = bundle["preprocessor"].transform(df)
    clf = bundle["classifier"]
    pred_idx = clf.predict(X)
    pred_labels = _decode_labels(pred_idx, bundle)
    probs = clf.predict_proba(X) if hasattr(clf, "predict_proba") else None
    class_names = schema.get("class_names", [])

    iso = bundle.get("isolation_forest")
    if iso is not None:
        iso_pred = iso.predict(X)
        iso_scores = iso.decision_function(X)
    else:
        iso_pred = np.ones(len(records), dtype=int)
        iso_scores = np.zeros(len(records), dtype=float)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    predictions: List[Dict[str, Any]] = []
    for i in range(len(records)):
        conf = float(np.max(probs[i])) if probs is not None else None
        label = str(pred_labels[i])
        top_probs = {}
        if probs is not None and class_names and len(class_names) == len(probs[i]):
            top_probs = {str(c): round(float(p), 4) for c, p in zip(class_names, probs[i])}
        predictions.append(
            {
                "record_index": i,
                "predicted_label": label,
                "is_malicious": label != "Benign",
                "confidence": round(conf, 4) if conf is not None else None,
                "confidence_is_calibrated": False,
                "class_probabilities": top_probs,
                "anomaly_detected": bool(iso_pred[i] == -1),
                "anomaly_score": round(float(iso_scores[i]), 5),
            }
        )

    return {
        "model_dataset": key,
        "model_name": schema.get("best_model_name", "unknown"),
        "model_version": schema.get("model_version", ""),
        "unsupported_schema": False,
        "schema_validation": schema_check,
        "record_count": len(predictions),
        "malicious_count": sum(1 for p in predictions if p["is_malicious"]),
        "anomaly_count": sum(1 for p in predictions if p["anomaly_detected"]),
        "inference_latency_ms": latency_ms,
        "predictions": predictions,
    }


def detect_anomaly_from_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Project summarized authentication/network event telemetry onto compatible trained model."""
    key = get_active_dataset_key()
    failed = sum(1 for e in events if e.get("event") == "login_failed")
    malware = sum(1 for e in events if e.get("event") == "malware_alert")
    total_bytes = sum(int(e.get("bytes", 0) or 0) for e in events)
    total_events = len(events)

    if not key:
        return {
            "model_dataset": None,
            "model_name": "no_trained_model",
            "unsupported_schema": True,
            "anomaly_detected": False,
            "anomaly_score": None,
            "confidence": None,
            "summary": "No trained ML model artifact found; rule-based detection handled separately.",
        }

    flow_proxy = {
        "dst_port": 22 if failed >= 2 else (443 if total_bytes > 0 else 80),
        "protocol": "6",
        "flow_duration": max(total_events * 1_000_000, 1000),
        "tot_fwd_pkts": max(total_events, 1),
        "tot_bwd_pkts": max(total_events - failed, 0),
        "totlen_fwd_pkts": total_bytes,
        "totlen_bwd_pkts": 0 if failed >= 3 else int(total_bytes * 0.25),
        "total_packets": max(total_events * 2 - failed, 1),
        "total_bytes": total_bytes,
    }
    res = predict_network_traffic([flow_proxy], dataset_key=key)
    if res.get("unsupported_schema"):
        return {
            "model_dataset": key,
            "model_name": res.get("model_name", "unknown"),
            "unsupported_schema": True,
            "anomaly_detected": False,
            "anomaly_score": None,
            "confidence": None,
            "note": res.get("error", "Incompatible event schema."),
        }

    p = res["predictions"][0]
    return {
        "model_dataset": key,
        "model_name": res["model_name"],
        "model_version": res.get("model_version", ""),
        "unsupported_schema": False,
        "predicted_traffic_class": p["predicted_label"],
        "anomaly_detected": p["anomaly_detected"],
        "anomaly_score": p["anomaly_score"],
        "confidence": p["confidence"],
        "inference_latency_ms": res["inference_latency_ms"],
        "note": "Network-flow telemetry projection via trained classifier & Isolation Forest; rule-based detections tracked separately.",
    }
