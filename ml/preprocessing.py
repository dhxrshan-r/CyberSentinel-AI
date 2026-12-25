"""Automated, leakage-free preprocessing pipelines for network traffic and system logs."""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import yaml
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "config" / "datasets.yaml"
PROCESSED_DIR = ROOT / "data" / "processed"
SUMMARY_PATH = PROCESSED_DIR / "preprocessing_summary.json"

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_RE = re.compile(r"(?:user|for|invalid user|account)\s+([A-Za-z0-9_.-]{2,32})", re.I)


def standardize_col(name: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9]+", "_", str(name).strip().lower()).strip("_")
    return clean or "col"


def normalize_attack_label(raw_label: Any) -> Tuple[str, int]:
    """Normalize raw dataset label while preserving original label separately."""
    s = str(raw_label).strip()
    low = s.lower()
    if low in {"benign", "normal", "0", "legitimate"}:
        return "Benign", 0
    if "ssh" in low and "brute" in low:
        return "SSH-BruteForce", 1
    if "ftp" in low and "brute" in low:
        return "FTP-BruteForce", 1
    if "brute" in low:
        return "BruteForce", 1
    if "slowhttptest" in low or "slowloris" in low or "hulk" in low or "goldeneye" in low or "dos" in low:
        if "ddos" in low:
            return "DDoS", 1
        return "DoS", 1
    if "bot" in low:
        return "Botnet", 1
    if "infiltration" in low:
        return "Infiltration", 1
    if "portscan" in low or "reconnaissance" in low:
        return "Reconnaissance", 1
    if "sql" in low or "xss" in low or "web" in low:
        return "Web-Attack", 1
    return s, 1


def _parse_timestamp_series(series: pd.Series) -> pd.Series:
    dt = pd.to_datetime(series, errors="coerce", dayfirst=True, utc=True)
    return dt.dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_profile_cfg(profile: str) -> Dict[str, Any]:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    return cfg["profiles"][profile]


def preprocess_network_dataset(
    dataset_key: str,
    raw_dir: Path,
    out_dir: Path,
    profile: str = "sample",
    chunksize: int = 25000,
) -> Dict[str, Any]:
    """Dataset-specific chunked cleaning, feature standardization, and leakage-free splitting."""
    t0 = time.perf_counter()
    csv_files = sorted([p for p in raw_dir.rglob("*.csv") if p.is_file()])
    if not csv_files:
        return {
            "dataset": dataset_key,
            "status": "skipped_no_raw_files",
            "original_records": 0,
            "processed_records": 0,
            "removed_records": 0,
            "feature_count": 0,
            "class_distribution": {},
            "missing_value_stats": {},
            "dataset_size_bytes": 0,
            "duration_seconds": round(time.perf_counter() - t0, 3),
        }

    prof_cfg = _load_profile_cfg(profile)
    max_rows_per_file = prof_cfg.get("max_rows_per_file")

    original_records = 0
    missing_before: Dict[str, int] = {}
    cleaned_chunks: List[pd.DataFrame] = []

    for csv_path in csv_files:
        rows_read_file = 0
        for chunk in pd.read_csv(csv_path, chunksize=chunksize, low_memory=False):
            if max_rows_per_file and rows_read_file >= int(max_rows_per_file):
                break
            if max_rows_per_file:
                remaining = int(max_rows_per_file) - rows_read_file
                chunk = chunk.iloc[:remaining]
            rows_read_file += len(chunk)
            original_records += len(chunk)

            chunk.columns = [standardize_col(c) for c in chunk.columns]

            # Identify label column (CICIDS uses 'label', UNSW uses 'attack_cat' / 'label')
            label_col = "label" if "label" in chunk.columns else ("attack_cat" if "attack_cat" in chunk.columns else None)
            if not label_col:
                continue

            # Drop repeated embedded CSV header lines (common in CSE-CIC-IDS2018)
            chunk = chunk[chunk[label_col].astype(str).str.lower() != label_col].copy()
            if chunk.empty:
                continue

            # Track missing values before imputation
            for col, cnt in chunk.isna().sum().items():
                if cnt > 0:
                    missing_before[col] = missing_before.get(col, 0) + int(cnt)

            # Preserve original label & provenance
            chunk["original_label"] = chunk[label_col].astype(str).str.strip()
            norm_res = chunk["original_label"].apply(normalize_attack_label)
            chunk["normalized_label"] = [x[0] for x in norm_res]
            chunk["binary_label"] = [x[1] for x in norm_res]
            chunk["source_dataset"] = dataset_key
            chunk["source_file"] = csv_path.name

            if "timestamp" in chunk.columns:
                chunk["timestamp_iso"] = _parse_timestamp_series(chunk["timestamp"])
            elif "stime" in chunk.columns:
                chunk["timestamp_iso"] = pd.to_datetime(pd.to_numeric(chunk["stime"], errors="coerce"), unit="s", utc=True).dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            else:
                chunk["timestamp_iso"] = None

            # Convert feature columns (except provenance/categoricals) to numeric, handle +/-inf
            categorical_keep = {"proto", "service", "state", "protocol"}
            provenance_cols = {"label", "attack_cat", "original_label", "normalized_label", "binary_label", "source_dataset", "source_file", "timestamp", "timestamp_iso", "flow_id", "src_ip", "dst_ip", "srcip", "dstip"}
            for col in chunk.columns:
                if col in provenance_cols or col in categorical_keep:
                    if col == "protocol":
                        chunk[col] = pd.to_numeric(chunk[col], errors="coerce").fillna(-1).astype(int).astype(str)
                    continue
                chunk[col] = pd.to_numeric(chunk[col], errors="coerce")

            chunk.replace([np.inf, -np.inf], np.nan, inplace=True)

            # Remove rows with invalid negative durations or missing labels
            if "flow_duration" in chunk.columns:
                chunk.loc[chunk["flow_duration"] < 0, "flow_duration"] = np.nan
            chunk = chunk.dropna(subset=["normalized_label"])
            cleaned_chunks.append(chunk)

    if not cleaned_chunks:
        return {
            "dataset": dataset_key,
            "status": "failed_no_valid_rows",
            "original_records": original_records,
            "processed_records": 0,
            "removed_records": original_records,
            "feature_count": 0,
            "class_distribution": {},
            "missing_value_stats": missing_before,
            "dataset_size_bytes": 0,
            "duration_seconds": round(time.perf_counter() - t0, 3),
        }

    df = pd.concat(cleaned_chunks, ignore_index=True)

    # Identify model feature columns (strictly excluding labels, raw timestamps, and identifiers)
    exclude_cols = {
        "label", "attack_cat", "original_label", "normalized_label", "binary_label",
        "source_dataset", "source_file", "timestamp", "timestamp_iso",
        "flow_id", "src_ip", "dst_ip", "srcip", "dstip",
    }
    feature_cols = [c for c in df.columns if c not in exclude_cols]

    # Deduplicate on model features + label BEFORE splitting so identical flows never leak across train/val/test
    df = df.drop_duplicates(subset=feature_cols + ["normalized_label"]).reset_index(drop=True)

    # Drop columns that are 100% NaN
    all_nan_cols = [c for c in df.columns if df[c].isna().all()]
    if all_nan_cols:
        df = df.drop(columns=all_nan_cols)
        feature_cols = [c for c in feature_cols if c in df.columns]

    # Drop rows with >50% missing features
    min_non_na = max(1, int(len(df.columns) * 0.5))
    df = df.dropna(thresh=min_non_na).reset_index(drop=True)

    # Extract lightweight derived features if standard CIC columns exist
    if {"tot_fwd_pkts", "tot_bwd_pkts"}.issubset(df.columns):
        df["total_packets"] = df["tot_fwd_pkts"].fillna(0) + df["tot_bwd_pkts"].fillna(0)
        df["fwd_bwd_pkt_ratio"] = df["tot_fwd_pkts"].fillna(0) / (df["tot_bwd_pkts"].fillna(0) + 1.0)
    if {"totlen_fwd_pkts", "totlen_bwd_pkts"}.issubset(df.columns):
        df["total_bytes"] = df["totlen_fwd_pkts"].fillna(0) + df["totlen_bwd_pkts"].fillna(0)

    # Recompute feature_cols cleanly after derived features and deduplicate strictly on feature_cols
    # so identical flow vectors (even with conflicting labels) never leak across train/val/test splits
    feature_cols = [c for c in df.columns if c not in exclude_cols]
    df = df.drop_duplicates(subset=feature_cols).reset_index(drop=True)

    processed_records = len(df)
    removed_records = max(original_records - processed_records, 0)

    categorical_cols = [c for c in feature_cols if df[c].dtype == object or str(df[c].dtype) == "string"]
    numeric_cols = [c for c in feature_cols if c not in categorical_cols]

    # Leakage-free stratified Train (70%) / Val (15%) / Test (15%) split BEFORE fitting any imputer/scaler
    strat = df["normalized_label"] if df["normalized_label"].value_counts().min() >= 5 else None
    train_df, temp_df = train_test_split(df, test_size=0.30, random_state=42, stratify=strat)
    strat_temp = temp_df["normalized_label"] if temp_df["normalized_label"].value_counts().min() >= 3 else None
    val_df, test_df = train_test_split(temp_df, test_size=0.50, random_state=42, stratify=strat_temp)

    # Verify zero feature overlap across splits
    tr_hashes = set(pd.util.hash_pandas_object(train_df[feature_cols], index=False).tolist())
    va_hashes = set(pd.util.hash_pandas_object(val_df[feature_cols], index=False).tolist())
    te_hashes = set(pd.util.hash_pandas_object(test_df[feature_cols], index=False).tolist())
    overlap_audit = {
        "train_val_overlap": len(tr_hashes & va_hashes),
        "train_test_overlap": len(tr_hashes & te_hashes),
        "val_test_overlap": len(va_hashes & te_hashes),
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    train_dir = PROCESSED_DIR / "training" / dataset_key
    train_dir.mkdir(parents=True, exist_ok=True)

    # Save cleaned splits as Parquet (memory-efficient) and CSV (in sample mode or summary sample)
    saved_bytes = 0
    for split_name, split_df in [("train", train_df), ("val", val_df), ("test", test_df)]:
        pq_path = train_dir / f"{split_name}.parquet"
        split_df.to_parquet(pq_path, index=False)
        saved_bytes += pq_path.stat().st_size
        if profile == "sample":
            csv_path = train_dir / f"{split_name}.csv"
            split_df.to_csv(csv_path, index=False)

    full_pq = out_dir / f"{dataset_key}_cleaned.parquet"
    df.to_parquet(full_pq, index=False)
    saved_bytes += full_pq.stat().st_size
    if profile == "sample":
        full_csv = out_dir / f"{dataset_key}_cleaned.csv"
        df.to_csv(full_csv, index=False)

    # Fit preprocessing transformer strictly on training data and save schema/metadata
    preprocessor = build_tabular_preprocessor(numeric_cols, categorical_cols)
    preprocessor.fit(train_df[feature_cols])
    prep_path = train_dir / "preprocessor.joblib"
    joblib.dump(preprocessor, prep_path)

    schema_meta = {
        "dataset": dataset_key,
        "feature_cols": feature_cols,
        "numeric_cols": numeric_cols,
        "categorical_cols": categorical_cols,
        "target_multiclass": "normalized_label",
        "target_binary": "binary_label",
        "splits": {"train": len(train_df), "val": len(val_df), "test": len(test_df)},
        "split_leakage_audit": overlap_audit,
    }
    (train_dir / "feature_schema.json").write_text(json.dumps(schema_meta, indent=2), encoding="utf-8")

    class_dist = {str(k): int(v) for k, v in df["normalized_label"].value_counts().items()}
    return {
        "dataset": dataset_key,
        "status": "preprocessed",
        "original_records": int(original_records),
        "processed_records": int(processed_records),
        "removed_records": int(removed_records),
        "feature_count": len(feature_cols),
        "class_distribution": class_dist,
        "missing_value_stats": missing_before,
        "dataset_size_bytes": int(saved_bytes),
        "duration_seconds": round(time.perf_counter() - t0, 3),
        "artifacts": {
            "cleaned_parquet": str(full_pq.relative_to(ROOT)),
            "train_parquet": str((train_dir / "train.parquet").relative_to(ROOT)),
            "val_parquet": str((train_dir / "val.parquet").relative_to(ROOT)),
            "test_parquet": str((train_dir / "test.parquet").relative_to(ROOT)),
            "preprocessor": str(prep_path.relative_to(ROOT)),
            "schema": str((train_dir / "feature_schema.json").relative_to(ROOT)),
        },
    }


def build_tabular_preprocessor(numeric_cols: List[str], categorical_cols: List[str]) -> ColumnTransformer:
    transformers = []
    if numeric_cols:
        transformers.append(
            (
                "num",
                Pipeline([("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler())]),
                numeric_cols,
            )
        )
    if categorical_cols:
        transformers.append(
            (
                "cat",
                Pipeline(
                    [
                        ("imputer", SimpleImputer(strategy="constant", fill_value="missing")),
                        ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
                    ]
                ),
                categorical_cols,
            )
        )
    return ColumnTransformer(transformers=transformers, remainder="drop")


def _classify_log_outcome(content: str, level: str) -> Tuple[str, int]:
    low = content.lower()
    lvl = str(level).upper()
    if any(k in low for k in ["failed password", "authentication failure", "invalid user", "failed publickey", "access denied"]):
        return "auth_failure", 1
    if any(k in low for k in ["accepted password", "session opened", "accepted publickey"]):
        return "auth_success", 0
    if any(k in low for k in ["error", "exception", "critical", "fatal", "corrupt", "denied", "blocked"]) or lvl in {"ERROR", "CRITICAL", "WARN"}:
        return "system_warning_or_error", 1
    return "normal_operational", 0


def preprocess_loghub(raw_dir: Path, out_dir: Path, profile: str = "sample") -> Dict[str, Any]:
    """Normalize LogHub structured logs across Linux, OpenSSH, Apache, Windows, and HDFS."""
    t0 = time.perf_counter()
    csv_files = sorted([p for p in raw_dir.rglob("*_structured.csv") if p.is_file()])
    if not csv_files:
        return {
            "dataset": "loghub",
            "status": "skipped_no_raw_files",
            "original_records": 0,
            "processed_records": 0,
            "removed_records": 0,
            "feature_count": 0,
            "class_distribution": {},
            "missing_value_stats": {},
            "dataset_size_bytes": 0,
            "duration_seconds": round(time.perf_counter() - t0, 3),
        }

    records: List[pd.DataFrame] = []
    original_records = 0
    missing_before: Dict[str, int] = {}

    for csv_path in csv_files:
        system_name = csv_path.parent.name
        df = pd.read_csv(csv_path, low_memory=False)
        original_records += len(df)
        for col, cnt in df.isna().sum().items():
            if cnt > 0:
                missing_before[f"{system_name}.{col}"] = int(cnt)

        content_s = df.get("Content", pd.Series("", index=df.index)).fillna("").astype(str)
        level_s = df.get("Level", pd.Series("INFO", index=df.index)).fillna("INFO").astype(str)
        comp_s = df.get("Component", pd.Series(system_name, index=df.index)).fillna(system_name).astype(str)
        eid_s = df.get("EventId", pd.Series("E0", index=df.index)).fillna("E0").astype(str)
        tmpl_s = df.get("EventTemplate", pd.Series("", index=df.index)).fillna("").astype(str)

        # Build normalized timestamp representation where available
        date_part = df.get("Date", df.get("Month", pd.Series("", index=df.index))).fillna("").astype(str)
        if "Day" in df.columns and "Month" not in df.columns:
            date_part = date_part + " " + df["Day"].fillna("").astype(str)
        time_part = df.get("Time", pd.Series("", index=df.index)).fillna("").astype(str)
        raw_ts = (date_part.str.strip() + " " + time_part.str.strip()).str.strip()

        outcomes = [_classify_log_outcome(c, l) for c, l in zip(content_s, level_s)]
        ips = [IP_RE.search(c).group(0) if IP_RE.search(c) else "" for c in content_s]
        users = [USER_RE.search(c).group(1) if USER_RE.search(c) else "" for c in content_s]

        norm_df = pd.DataFrame(
            {
                "source_system": system_name,
                "source_file": csv_path.name,
                "line_id": pd.to_numeric(df.get("LineId", pd.Series(range(1, len(df) + 1))), errors="coerce").fillna(0).astype(int),
                "raw_timestamp": raw_ts,
                "level": level_s,
                "component": comp_s,
                "event_id": eid_s,
                "event_template": tmpl_s,
                "content": content_s,
                "extracted_ip": ips,
                "extracted_account": users,
                "log_category": [o[0] for o in outcomes],
                "security_relevant": [o[1] for o in outcomes],
                "content_length": content_s.str.len(),
            }
        )
        records.append(norm_df)

    full_df = pd.concat(records, ignore_index=True)
    full_df = full_df.drop_duplicates(subset=["source_system", "raw_timestamp", "content"]).reset_index(drop=True)

    out_dir.mkdir(parents=True, exist_ok=True)
    pq_path = out_dir / "loghub_normalized.parquet"
    csv_out = out_dir / "loghub_normalized.csv"
    full_df.to_parquet(pq_path, index=False)
    full_df.to_csv(csv_out, index=False)

    processed_records = len(full_df)
    class_dist = {str(k): int(v) for k, v in full_df["log_category"].value_counts().items()}
    return {
        "dataset": "loghub",
        "status": "preprocessed",
        "original_records": int(original_records),
        "processed_records": int(processed_records),
        "removed_records": int(max(original_records - processed_records, 0)),
        "feature_count": len(full_df.columns),
        "class_distribution": class_dist,
        "missing_value_stats": missing_before,
        "dataset_size_bytes": int(pq_path.stat().st_size + csv_out.stat().st_size),
        "duration_seconds": round(time.perf_counter() - t0, 3),
        "artifacts": {
            "parquet": str(pq_path.relative_to(ROOT)),
            "csv": str(csv_out.relative_to(ROOT)),
        },
    }


def run_preprocessing(profile: str = "sample", generate_eda: bool = True) -> Dict[str, Any]:
    """Validate raw datasets, run dataset-specific preprocessing pipelines, and optionally generate EDA plots."""
    from ml.validation import validate_all_datasets

    t0 = time.perf_counter()
    validation = validate_all_datasets(save_report=True)
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    results: Dict[str, Any] = {}
    for key, dcfg in cfg["datasets"].items():
        val_info = validation.get("datasets", {}).get(key, {})
        val_status = val_info.get("validation_status", "missing")
        if val_status in {"corrupted", "incomplete_partial_download"}:
            results[key] = {
                "dataset": key,
                "status": f"rejected_{val_status}",
                "original_records": 0,
                "processed_records": 0,
                "removed_records": 0,
                "feature_count": 0,
                "class_distribution": {},
                "missing_value_stats": {},
                "dataset_size_bytes": 0,
                "duration_seconds": 0.0,
                "error": f"Refused preprocessing due to validation status: {val_status}",
            }
            continue
        raw_dir = ROOT / dcfg["raw_dir"]
        out_dir = ROOT / dcfg["processed_dir"]
        if dcfg["category"] == "network_traffic":
            results[key] = preprocess_network_dataset(key, raw_dir, out_dir, profile=profile)
        elif key == "loghub":
            results[key] = preprocess_loghub(raw_dir, out_dir, profile=profile)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "profile": profile,
        "validation_summary": validation.get("summary", {}),
        "total_duration_seconds": round(time.perf_counter() - t0, 3),
        "total_original_records": sum(r.get("original_records", 0) for r in results.values()),
        "total_processed_records": sum(r.get("processed_records", 0) for r in results.values()),
        "total_removed_records": sum(r.get("removed_records", 0) for r in results.values()),
        "datasets": results,
    }
    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    if generate_eda:
        try:
            from ml.eda import generate_eda_visualizations

            for ds_key, ds_res in results.items():
                if ds_res.get("status") == "preprocessed" and ds_key != "loghub":
                    eda_res = generate_eda_visualizations(dataset_key=ds_key)
                    summary["eda"] = eda_res
                    SUMMARY_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")
                    break
        except Exception as exc:
            summary["eda_error"] = str(exc)
            SUMMARY_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    return summary
