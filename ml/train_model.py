"""Train, evaluate, select, and store ML threat detection models on validated real datasets."""

from __future__ import annotations

import argparse
import gc
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.evaluate_model import evaluate_anomaly_detector, evaluate_supervised
from ml.preprocessing import build_tabular_preprocessor
from ml.validation import validate_all_datasets

PROCESSED_TRAIN_DIR = ROOT / "data" / "processed" / "training"
MODELS_DIR = ROOT / "models"


def _get_transformed_feature_names(preprocessor: Any, fallback_cols: List[str]) -> List[str]:
    try:
        names = list(preprocessor.get_feature_names_out())
        return [str(n).split("__", 1)[-1] for n in names]
    except Exception:
        return fallback_cols


def _save_canonical_artifacts(target_dir: Path, artifacts_data: Dict[str, Any]) -> Dict[str, str]:
    target_dir.mkdir(parents=True, exist_ok=True)
    clf_p = target_dir / "threat_classifier.joblib"
    anom_p = target_dir / "anomaly_detector.joblib"
    prep_p = target_dir / "preprocessing_pipeline.joblib"
    schema_p = target_dir / "feature_schema.json"
    label_p = target_dir / "label_mapping.json"
    meta_p = target_dir / "model_metadata.json"
    eval_p = target_dir / "evaluation_metrics.json"

    joblib.dump(artifacts_data["classifier"], clf_p)
    joblib.dump(artifacts_data["anomaly_detector"], anom_p)
    joblib.dump(artifacts_data["preprocessor"], prep_p)
    schema_p.write_text(json.dumps(artifacts_data["feature_schema"], indent=2), encoding="utf-8")
    label_p.write_text(json.dumps(artifacts_data["label_mapping"], indent=2), encoding="utf-8")
    meta_p.write_text(json.dumps(artifacts_data["model_metadata"], indent=2), encoding="utf-8")
    eval_p.write_text(json.dumps(artifacts_data["evaluation_metrics"], indent=2), encoding="utf-8")

    return {
        "threat_classifier": str(clf_p.relative_to(ROOT)),
        "anomaly_detector": str(anom_p.relative_to(ROOT)),
        "preprocessing_pipeline": str(prep_p.relative_to(ROOT)),
        "feature_schema": str(schema_p.relative_to(ROOT)),
        "label_mapping": str(label_p.relative_to(ROOT)),
        "model_metadata": str(meta_p.relative_to(ROOT)),
        "evaluation_metrics": str(eval_p.relative_to(ROOT)),
    }


def train_for_dataset(
    dataset_key: str,
    profile: str = "sample",
    max_train_rows: Optional[int] = None,
    n_jobs: int = -1,
    progress_cb: Optional[Callable[[str, int], None]] = None,
) -> Dict[str, Any]:
    """Train supervised classifiers and Isolation Forest on preprocessed splits for one dataset."""
    def _emit(msg: str, pct: int) -> None:
        if progress_cb:
            progress_cb(msg, pct)

    ds_dir = PROCESSED_TRAIN_DIR / dataset_key
    if not (ds_dir / "train.parquet").exists():
        raise FileNotFoundError(f"Preprocessed training data not found at {ds_dir}. Run scripts/preprocess_datasets.py first.")

    _emit(f"Loading preprocessed splits for {dataset_key}...", 10)
    schema = json.loads((ds_dir / "feature_schema.json").read_text(encoding="utf-8"))
    feature_cols: List[str] = schema["feature_cols"]
    numeric_cols: List[str] = schema["numeric_cols"]
    categorical_cols: List[str] = schema["categorical_cols"]

    train_df = pd.read_parquet(ds_dir / "train.parquet")
    val_df = pd.read_parquet(ds_dir / "val.parquet")
    test_df = pd.read_parquet(ds_dir / "test.parquet")

    if max_train_rows and len(train_df) > max_train_rows:
        train_df = train_df.sample(n=max_train_rows, random_state=42).reset_index(drop=True)

    # Fit preprocessor strictly on training split to prevent data leakage
    preprocessor = build_tabular_preprocessor(numeric_cols, categorical_cols)
    X_train = np.asarray(preprocessor.fit_transform(train_df[feature_cols]), dtype=np.float32)
    X_val = np.asarray(preprocessor.transform(val_df[feature_cols]), dtype=np.float32)
    X_test = np.asarray(preprocessor.transform(test_df[feature_cols]), dtype=np.float32)
    transformed_names = _get_transformed_feature_names(preprocessor, feature_cols)

    le = LabelEncoder()
    y_train = le.fit_transform(train_df["normalized_label"].astype(str))
    y_val = le.transform(val_df["normalized_label"].astype(str))
    y_test = le.transform(test_df["normalized_label"].astype(str))
    class_names = list(le.classes_)
    benign_idx = class_names.index("Benign") if "Benign" in class_names else 0

    y_train_bin = train_df["binary_label"].astype(int).to_numpy()
    y_test_bin = test_df["binary_label"].astype(int).to_numpy()
    del train_df, val_df, test_df
    gc.collect()

    candidates = {
        "logistic_regression": LogisticRegression(max_iter=600, class_weight="balanced", random_state=42),
        "random_forest": RandomForestClassifier(
            n_estimators=120 if profile == "sample" else 200,
            max_depth=18,
            class_weight="balanced_subsample",
            n_jobs=n_jobs,
            random_state=42,
        ),
        "xgboost": XGBClassifier(
            n_estimators=120 if profile == "sample" else 200,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.85,
            colsample_bytree=0.85,
            eval_metric="mlogloss",
            n_jobs=n_jobs,
            random_state=42,
        ),
    }

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_results: Dict[str, Any] = {}
    best_name = None
    best_sel_score = -1e9
    best_model = None

    step_pct = 25
    for name, clf in candidates.items():
        _emit(f"Training {name} on {dataset_key} ({len(X_train)} train rows)...", step_pct)
        t0 = time.perf_counter()
        clf.fit(X_train, y_train)
        train_sec = round(time.perf_counter() - t0, 3)

        val_metrics = evaluate_supervised(clf, X_val, y_val, class_names, benign_idx, feature_names=transformed_names)
        test_metrics = evaluate_supervised(clf, X_test, y_test, class_names, benign_idx, feature_names=transformed_names)

        model_results[name] = {
            "train_duration_seconds": train_sec,
            "val_metrics": val_metrics,
            "test_metrics": test_metrics,
        }
        if val_metrics["selection_score"] > best_sel_score:
            best_sel_score = val_metrics["selection_score"]
            best_name = name
            best_model = clf
        step_pct += 18

    _emit(f"Training Isolation Forest anomaly detector on {dataset_key}...", 80)
    benign_mask = y_train_bin == 0
    X_if_fit = X_train[benign_mask] if int(benign_mask.sum()) >= 100 else X_train
    contamination = min(max(float(y_train_bin.mean()), 0.01), 0.45)
    t_if = time.perf_counter()
    iso_forest = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        max_samples=min(len(X_if_fit), 10000),
        random_state=42,
        n_jobs=n_jobs,
    )
    iso_forest.fit(X_if_fit)
    if_train_sec = round(time.perf_counter() - t_if, 3)
    if_test_metrics = evaluate_anomaly_detector(iso_forest, X_test, y_test_bin)
    model_results["isolation_forest"] = {
        "train_duration_seconds": if_train_sec,
        "contamination": round(contamination, 4),
        "test_metrics": if_test_metrics,
    }

    trained_at = datetime.now(timezone.utc).isoformat()
    model_version = f"{dataset_key}-{best_name}-v2.0-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}"
    schema_out = {
        **schema,
        "transformed_feature_names": transformed_names,
        "class_names": class_names,
        "benign_index": benign_idx,
        "best_model_name": best_name,
        "model_version": model_version,
        "trained_at": trained_at,
    }
    label_mapping = {
        "index_to_label": {str(i): lbl for i, lbl in enumerate(class_names)},
        "label_to_index": {lbl: int(i) for i, lbl in enumerate(class_names)},
        "benign_label": "Benign",
        "benign_index": benign_idx,
    }
    selection_rationale = (
        f"Selected {best_name} via multi-criteria validation score ({best_sel_score:.5f}) "
        f"balancing weighted/macro F1 ({model_results[best_name]['val_metrics']['f1_weighted']:.4f}/"
        f"{model_results[best_name]['val_metrics']['f1_macro']:.4f}), "
        f"low FPR ({model_results[best_name]['val_metrics']['false_positive_rate']:.4f}), "
        f"low FNR ({model_results[best_name]['val_metrics']['false_negative_rate']:.4f}), and "
        f"CPU latency ({model_results[best_name]['val_metrics']['inference_latency_ms_per_sample']} ms/sample)."
    )
    model_metadata = {
        "dataset": dataset_key,
        "dataset_provenance": f"Official {dataset_key} preprocessed splits (data/processed/training/{dataset_key})",
        "profile": profile,
        "model_version": model_version,
        "best_model": best_name,
        "selection_rationale": selection_rationale,
        "trained_at": trained_at,
        "training_config": {
            "n_jobs": n_jobs,
            "max_train_rows": max_train_rows,
            "train_samples": int(len(X_train)),
            "val_samples": int(len(X_val)),
            "test_samples": int(len(X_test)),
            "feature_count": len(feature_cols),
        },
        "split_leakage_audit": schema.get("split_leakage_audit", {}),
        "probability_calibration": "uncalibrated_native_predict_proba (raw model probabilities; not Platt/isotonic calibrated)",
        "metric_definitions": {
            "multiclass": "Weighted/Macro F1 and multiclass confusion matrix across all normalized traffic labels.",
            "binary_attack_detection": "Benign=0 vs Attack=1; FPR = FP / (FP + TN), FNR = FN / (FN + TP).",
        },
    }
    eval_metrics_doc = {
        "dataset": dataset_key,
        "model_version": model_version,
        "best_model": best_name,
        "selection_rationale": selection_rationale,
        "best_test_metrics": model_results[best_name]["test_metrics"],
        "models": model_results,
    }

    artifacts_bundle = {
        "classifier": best_model,
        "anomaly_detector": iso_forest,
        "preprocessor": preprocessor,
        "feature_schema": schema_out,
        "label_mapping": label_mapping,
        "model_metadata": model_metadata,
        "evaluation_metrics": eval_metrics_doc,
    }

    _emit(f"Saving model artifacts for {dataset_key}...", 92)
    # 1. Save schema-isolated artifacts under models/{dataset_key}/
    ds_artifacts = _save_canonical_artifacts(MODELS_DIR / dataset_key, artifacts_bundle)
    # 2. Save label encoder alongside dataset artifacts for compatibility
    joblib.dump(le, MODELS_DIR / f"{dataset_key}_label_encoder.joblib")
    joblib.dump(best_model, MODELS_DIR / f"{dataset_key}_best_classifier.joblib")
    joblib.dump(iso_forest, MODELS_DIR / f"{dataset_key}_isolation_forest.joblib")
    joblib.dump(preprocessor, MODELS_DIR / f"{dataset_key}_preprocessor.joblib")
    (MODELS_DIR / f"{dataset_key}_feature_schema.json").write_text(json.dumps(schema_out, indent=2), encoding="utf-8")

    return {
        "dataset": dataset_key,
        "profile": profile,
        "status": "trained",
        "model_version": model_version,
        "trained_at": trained_at,
        "best_model": best_name,
        "selection_rationale": selection_rationale,
        "best_test_metrics": model_results[best_name]["test_metrics"],
        "models": model_results,
        "artifacts": ds_artifacts,
        "canonical_bundle": artifacts_bundle,
    }


def train_all(
    profile: str = "sample",
    dataset: str | None = None,
    max_train_rows: Optional[int] = None,
    n_jobs: int = -1,
    progress_cb: Optional[Callable[[str, int], None]] = None,
) -> Dict[str, Any]:
    # Refuse to train if raw datasets are corrupted or incomplete
    validation = validate_all_datasets(save_report=True)
    corrupted = validation["summary"].get("corrupted_or_incomplete_datasets", [])
    if corrupted and (dataset in corrupted or dataset is None):
        raise RuntimeError(f"Refusing to train on corrupted/incomplete dataset(s): {corrupted}")

    available = [
        p.name
        for p in sorted(PROCESSED_TRAIN_DIR.iterdir())
        if p.is_dir() and (p / "train.parquet").exists()
    ] if PROCESSED_TRAIN_DIR.exists() else []

    targets = [dataset] if dataset else available
    if not targets:
        raise RuntimeError("No preprocessed datasets found in data/processed/training/. Run scripts/preprocess_datasets.py first.")

    all_reports: Dict[str, Any] = {}
    primary_bundle = None
    for ds in targets:
        res = train_for_dataset(ds, profile=profile, max_train_rows=max_train_rows, n_jobs=n_jobs, progress_cb=progress_cb)
        if primary_bundle is None:
            primary_bundle = res.pop("canonical_bundle")
        else:
            res.pop("canonical_bundle", None)
        all_reports[ds] = res

    # Publish canonical top-level artifacts in models/ for active schema
    top_artifacts = _save_canonical_artifacts(MODELS_DIR, primary_bundle) if primary_bundle else {}

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "profile": profile,
        "active_dataset": targets[0],
        "canonical_artifacts": top_artifacts,
        "datasets": all_reports,
    }
    (MODELS_DIR / "training_metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if progress_cb:
        progress_cb("Training and evaluation completed.", 100)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Train CyberSentinel AI intrusion detection & anomaly models.")
    parser.add_argument("--profile", choices=["sample", "full"], default="sample")
    parser.add_argument("--dataset", default=None, help="Optional specific dataset key (e.g. cicids2018).")
    parser.add_argument("--max-train-rows", type=int, default=None, help="Optional cap on training rows for memory limits.")
    parser.add_argument("--n-jobs", type=int, default=-1, help="CPU worker count (-1 uses all cores).")
    args = parser.parse_args()

    report = train_all(
        profile=args.profile,
        dataset=args.dataset,
        max_train_rows=args.max_train_rows,
        n_jobs=args.n_jobs,
        progress_cb=lambda msg, pct: print(f"[TRAIN {pct}%] {msg}"),
    )
    print("\n=== ML Model Training & Evaluation Summary ===")
    for ds, info in report["datasets"].items():
        bm = info["best_model"]
        tm = info["best_test_metrics"]
        print(
            f"Dataset {ds} ({info['model_version']}): best={bm} | Acc={tm['accuracy']:.4f}, "
            f"Prec={tm['precision_weighted']:.4f}, Rec={tm['recall_weighted']:.4f}, "
            f"WeightedF1={tm['f1_weighted']:.4f}, MacroF1={tm['f1_macro']:.4f}, "
            f"FPR={tm['false_positive_rate']:.4f}, FNR={tm['false_negative_rate']:.4f}, "
            f"Latency={tm['inference_latency_ms_per_sample']} ms/sample"
        )
        if_m = info["models"]["isolation_forest"]["test_metrics"]
        print(
            f"  Isolation Forest: Acc={if_m['accuracy']:.4f}, Prec={if_m['precision']:.4f}, "
            f"Rec={if_m['recall']:.4f}, F1={if_m['f1_score']:.4f}, "
            f"FPR={if_m['false_positive_rate']:.4f}, FNR={if_m['false_negative_rate']:.4f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
