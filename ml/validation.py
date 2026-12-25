"""Dataset validation module: verifies sizes, formats, record counts, labels, and completeness."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "data" / "metadata" / "dataset_manifest.json"
REPORTS_DIR = ROOT / "reports"


def _validate_csv_file(path: Path, expected_label_cols: tuple[str, ...] = ("Label", "label", "attack_cat")) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "file": str(path.relative_to(ROOT)),
        "size_bytes": path.stat().st_size,
        "format": "csv",
        "valid": False,
        "record_count": 0,
        "columns": 0,
        "labels": {},
        "issues": [],
    }
    if path.stat().st_size == 0:
        info["issues"].append("File is empty (0 bytes).")
        return info

    try:
        # Read header and sample chunk + full row count in chunks to stay memory-safe
        label_counts: Dict[str, int] = {}
        total_rows = 0
        col_count = 0
        found_label_col = None

        for chunk in pd.read_csv(path, chunksize=25000, low_memory=False):
            if col_count == 0:
                col_count = len(chunk.columns)
                for c in expected_label_cols:
                    if c in chunk.columns:
                        found_label_col = c
                        break
            total_rows += len(chunk)
            if found_label_col:
                vc = chunk[found_label_col].astype(str).value_counts().to_dict()
                for k, v in vc.items():
                    if k.lower() != found_label_col.lower():
                        label_counts[k] = label_counts.get(k, 0) + int(v)

        info["record_count"] = total_rows
        info["columns"] = col_count
        info["labels"] = label_counts

        if total_rows == 0:
            info["issues"].append("CSV contains header only (0 data rows).")
        elif col_count < 3:
            info["issues"].append(f"Unexpectedly low column count ({col_count}).")
        elif any("html" in str(c).lower() for c in (list(label_counts.keys())[:3])):
            info["issues"].append("CSV appears to contain HTML error content instead of tabular data.")
        else:
            info["valid"] = True
    except Exception as exc:
        info["issues"].append(f"CSV parse error: {exc}")
    return info


def _validate_log_file(path: Path) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "file": str(path.relative_to(ROOT)),
        "size_bytes": path.stat().st_size,
        "format": path.suffix.lstrip("."),
        "valid": False,
        "record_count": 0,
        "issues": [],
    }
    if path.stat().st_size == 0:
        info["issues"].append("Log file is empty.")
        return info
    try:
        if path.suffix.lower() == ".csv":
            df = pd.read_csv(path, low_memory=False)
            info["record_count"] = len(df)
            if len(df) == 0:
                info["issues"].append("Empty CSV.")
            else:
                info["valid"] = True
        else:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                lines = sum(1 for _ in f)
            info["record_count"] = lines
            info["valid"] = lines > 0
    except Exception as exc:
        info["issues"].append(f"Parse error: {exc}")
    return info


def _validate_json_file(path: Path) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "file": str(path.relative_to(ROOT)),
        "size_bytes": path.stat().st_size,
        "format": "json",
        "valid": False,
        "record_count": 0,
        "issues": [],
    }
    if path.stat().st_size == 0:
        info["issues"].append("JSON file is empty.")
        return info
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for k in ("objects", "vulnerabilities"):
                if isinstance(data.get(k), list):
                    info["record_count"] = len(data[k])
                    break
        elif isinstance(data, list):
            info["record_count"] = len(data)
        info["valid"] = True
    except Exception as exc:
        info["issues"].append(f"Invalid JSON: {exc}")
    return info


def validate_all_datasets(save_report: bool = True) -> Dict[str, Any]:
    """Inspect all raw datasets, knowledge directories, and manifest for integrity and completeness."""
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")) if MANIFEST_PATH.exists() else {"datasets": {}, "knowledge_sources": {}}

    dataset_dirs = {
        "cicids2017": ROOT / "data" / "raw" / "cicids2017",
        "cicids2018": ROOT / "data" / "raw" / "cicids2018",
        "unsw_nb15": ROOT / "data" / "raw" / "unsw_nb15",
        "loghub": ROOT / "data" / "raw" / "loghub",
    }

    datasets_report: Dict[str, Any] = {}
    for key, dpath in dataset_dirs.items():
        m_entry = manifest.get("datasets", {}).get(key, {})
        part_files = list(dpath.rglob("*.part")) if dpath.exists() else []
        csv_files = sorted([p for p in dpath.rglob("*.csv") if p.is_file()]) if dpath.exists() else []
        log_files = sorted([p for p in dpath.rglob("*.log") if p.is_file()]) if dpath.exists() else []

        file_checks: List[Dict[str, Any]] = []
        if key == "loghub":
            for p in csv_files + log_files:
                file_checks.append(_validate_log_file(p))
        else:
            for p in csv_files:
                file_checks.append(_validate_csv_file(p))

        corrupted = [f for f in file_checks if not f["valid"]]
        total_records = sum(f["record_count"] for f in file_checks if f["format"] == "csv")
        total_bytes = sum(f["size_bytes"] for f in file_checks)

        # Aggregate labels for network datasets
        agg_labels: Dict[str, int] = {}
        for f in file_checks:
            for lbl, cnt in f.get("labels", {}).items():
                agg_labels[lbl] = agg_labels.get(lbl, 0) + cnt

        if part_files:
            status = "incomplete_partial_download"
        elif not file_checks:
            status = "missing_or_blocked" if m_entry.get("status") == "blocked" else "missing"
        elif corrupted:
            status = "corrupted"
        else:
            status = "valid"

        datasets_report[key] = {
            "dataset": key,
            "directory": str(dpath.relative_to(ROOT)),
            "validation_status": status,
            "manifest_status": m_entry.get("status", "unknown"),
            "manifest_blocker": m_entry.get("error"),
            "file_count": len(file_checks),
            "valid_files": len(file_checks) - len(corrupted),
            "corrupted_files": [c["file"] for c in corrupted],
            "incomplete_part_files": [str(p.relative_to(ROOT)) for p in part_files],
            "total_size_bytes": total_bytes,
            "total_csv_records": total_records,
            "labels": agg_labels,
            "files": file_checks,
            "ready_for_training": status == "valid" and key != "loghub" and len(agg_labels) >= 2,
        }

    # Validate data/knowledge/
    knowledge_dir = ROOT / "data" / "knowledge"
    knowledge_report: Dict[str, Any] = {}
    if knowledge_dir.exists():
        for sub in sorted([p for p in knowledge_dir.iterdir() if p.is_dir()]):
            files = [p for p in sub.rglob("*") if p.is_file()]
            empty_files = [str(p.relative_to(ROOT)) for p in files if p.stat().st_size == 0]
            json_checks = [_validate_json_file(p) for p in files if p.suffix.lower() == ".json"]
            bad_json = [j["file"] for j in json_checks if not j["valid"]]
            knowledge_report[sub.name] = {
                "directory": str(sub.relative_to(ROOT)),
                "file_count": len(files),
                "total_size_bytes": sum(p.stat().st_size for p in files),
                "empty_files": empty_files,
                "corrupted_json": bad_json,
                "valid": len(files) > 0 and not empty_files and not bad_json,
            }

    report = {
        "validated_at": datetime.now(timezone.utc).isoformat(),
        "manifest_present": MANIFEST_PATH.exists(),
        "datasets": datasets_report,
        "knowledge_directories": knowledge_report,
        "summary": {
            "valid_datasets": [k for k, v in datasets_report.items() if v["validation_status"] == "valid"],
            "missing_or_blocked_datasets": [k for k, v in datasets_report.items() if "missing" in v["validation_status"]],
            "corrupted_or_incomplete_datasets": [k for k, v in datasets_report.items() if v["validation_status"] in {"corrupted", "incomplete_partial_download"}],
            "trainable_datasets": [k for k, v in datasets_report.items() if v["ready_for_training"]],
        },
    }

    if save_report:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        (REPORTS_DIR / "dataset_validation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

        md_lines = [
            "# CyberSentinel AI — Dataset Validation Report",
            f"\nGenerated: `{report['validated_at']}`",
            f"- Valid datasets: `{', '.join(report['summary']['valid_datasets']) or 'None'}`",
            f"- Trainable labeled datasets: `{', '.join(report['summary']['trainable_datasets']) or 'None'}`",
            f"- Missing / blocked datasets: `{', '.join(report['summary']['missing_or_blocked_datasets']) or 'None'}`",
            f"- Corrupted / incomplete datasets: `{', '.join(report['summary']['corrupted_or_incomplete_datasets']) or 'None'}`",
            "\n## Dataset Details\n",
            "| Dataset | Status | Files | Size (MB) | CSV Records | Trainable | Notes |",
            "|---|---|---:|---:|---:|---|---|",
        ]
        for k, d in datasets_report.items():
            mb = d["total_size_bytes"] / (1024 * 1024)
            note = d["manifest_blocker"] or ("Corrupted: " + ", ".join(d["corrupted_files"]) if d["corrupted_files"] else "Validated")
            md_lines.append(
                f"| {k} | `{d['validation_status']}` | {d['valid_files']}/{d['file_count']} | {mb:.2f} | {d['total_csv_records']} | {d['ready_for_training']} | {note} |"
            )
        md_lines.append("\n## Knowledge Directories\n")
        for k, kd in knowledge_report.items():
            mb = kd["total_size_bytes"] / (1024 * 1024)
            md_lines.append(f"- **{k}**: valid=`{kd['valid']}`, files={kd['file_count']}, size={mb:.2f} MB")

        (REPORTS_DIR / "dataset_validation_report.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    return report


if __name__ == "__main__":
    res = validate_all_datasets(save_report=True)
    print(json.dumps(res["summary"], indent=2))
