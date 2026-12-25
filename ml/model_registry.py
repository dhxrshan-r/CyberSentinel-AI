"""Subphase 7.2: Versioned ML Model Registry with checksums, promotion gates, and rollback."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
REGISTRY_DIR = MODELS_DIR / "registry"
REGISTRY_MANIFEST = REGISTRY_DIR / "registry_manifest.json"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_manifest() -> Dict[str, Any]:
    REGISTRY_DIR.mkdir(parents=True, exist_ok=True)
    if REGISTRY_MANIFEST.exists():
        try:
            return json.loads(REGISTRY_MANIFEST.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"active_version": None, "rollback_version": None, "models": {}}


def _save_manifest(manifest: Dict[str, Any]) -> None:
    REGISTRY_DIR.mkdir(parents=True, exist_ok=True)
    tmp = REGISTRY_MANIFEST.with_suffix(".tmp")
    tmp.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    tmp.replace(REGISTRY_MANIFEST)


def ensure_baseline_registered() -> Dict[str, Any]:
    """Ensure the existing verified Phase 2/3 production model is registered as baseline & rollback candidate."""
    manifest = _load_manifest()
    meta_p = MODELS_DIR / "model_metadata.json"
    eval_p = MODELS_DIR / "evaluation_metrics.json"
    if not meta_p.exists() or not (MODELS_DIR / "threat_classifier.joblib").exists():
        return manifest

    meta = json.loads(meta_p.read_text(encoding="utf-8"))
    ev = json.loads(eval_p.read_text(encoding="utf-8")) if eval_p.exists() else {}
    ver = str(meta.get("model_version") or "baseline-xgboost-v2.0")

    if ver not in manifest["models"]:
        ver_dir = REGISTRY_DIR / ver
        ver_dir.mkdir(parents=True, exist_ok=True)
        files = [
            "threat_classifier.joblib",
            "anomaly_detector.joblib",
            "preprocessing_pipeline.joblib",
            "feature_schema.json",
            "label_mapping.json",
            "model_metadata.json",
            "evaluation_metrics.json",
        ]
        checksums: Dict[str, str] = {}
        for fname in files:
            src = MODELS_DIR / fname
            if src.exists():
                dst = ver_dir / fname
                if not dst.exists():
                    shutil.copy2(src, dst)
                checksums[fname] = _sha256(dst)

        manifest["models"][ver] = {
            "model_version": ver,
            "dataset": meta.get("dataset", "cicids2018"),
            "algorithm": meta.get("best_model", "xgboost"),
            "trained_at": meta.get("trained_at"),
            "registered_at": _utc_now(),
            "calibrated": bool(meta.get("calibrated", False)),
            "calibration_method": meta.get("calibration_method", "none"),
            "dataset_fingerprint": meta.get("dataset_sha256", "cicids2018_cleaned"),
            "artifact_checksums": checksums,
            "evaluation_summary": {
                k: ev.get("best_test_metrics", {}).get(k)
                for k in ["accuracy", "f1_weighted", "f1_macro", "false_positive_rate", "false_negative_rate"]
            },
            "promotion_status": "active",
            "artifact_dir": str(ver_dir.relative_to(ROOT)),
        }
        if not manifest.get("active_version"):
            manifest["active_version"] = ver
        if not manifest.get("rollback_version"):
            manifest["rollback_version"] = ver
        _save_manifest(manifest)
    return manifest


def register_candidate_model(
    model_version: str,
    artifact_dir: Path,
    metadata: Dict[str, Any],
    evaluation_summary: Dict[str, Any],
    calibration_metadata: Optional[Dict[str, Any]] = None,
    dataset_fingerprint: str = "",
) -> Dict[str, Any]:
    """Register a candidate model version into models/registry/ with SHA-256 verification."""
    manifest = ensure_baseline_registered()
    target_dir = REGISTRY_DIR / model_version
    target_dir.mkdir(parents=True, exist_ok=True)

    checksums: Dict[str, str] = {}
    for item in artifact_dir.iterdir():
        if item.is_file():
            dst = target_dir / item.name
            if item.resolve() != dst.resolve():
                shutil.copy2(item, dst)
            checksums[item.name] = _sha256(dst)

    entry = {
        "model_version": model_version,
        "dataset": metadata.get("dataset", "cicids2018"),
        "algorithm": metadata.get("algorithm", "unknown"),
        "trained_at": metadata.get("trained_at", _utc_now()),
        "registered_at": _utc_now(),
        "calibrated": bool((calibration_metadata or {}).get("calibrated", False)),
        "calibration_method": (calibration_metadata or {}).get("method", "none"),
        "calibration_metadata": calibration_metadata or {},
        "dataset_fingerprint": dataset_fingerprint,
        "feature_schema": metadata.get("feature_schema", {}),
        "training_config": metadata.get("training_config", {}),
        "artifact_checksums": checksums,
        "evaluation_summary": evaluation_summary,
        "promotion_status": "candidate",
        "artifact_dir": str(target_dir.relative_to(ROOT)),
    }
    manifest["models"][model_version] = entry
    _save_manifest(manifest)
    return entry


def verify_version_integrity(model_version: str) -> Dict[str, Any]:
    manifest = ensure_baseline_registered()
    entry = manifest["models"].get(model_version)
    if not entry:
        return {"ok": False, "error": f"Unknown model version '{model_version}'"}
    vdir = ROOT / str(entry["artifact_dir"]).replace("\\", "/")
    mismatches: List[str] = []
    for fname, expected_hash in entry.get("artifact_checksums", {}).items():
        p = vdir / fname
        if not p.exists() or _sha256(p) != expected_hash:
            mismatches.append(fname)
    return {"ok": len(mismatches) == 0, "mismatches": mismatches, "model_version": model_version}


def evaluate_promotion_criteria(
    candidate_metrics: Dict[str, Any],
    baseline_metrics: Dict[str, Any],
    max_benign_fpr: float = 0.05,
    min_macro_f1: float = 0.72,
) -> Dict[str, Any]:
    """Validation-based acceptance gate preventing harmful promotions."""
    cand_fpr = float(candidate_metrics.get("benign_fpr", candidate_metrics.get("false_positive_rate", 1.0)))
    cand_f1 = float(candidate_metrics.get("f1_macro", 0.0))
    cand_unk = float(candidate_metrics.get("unknown_recall_at_5pct_fpr", 0.0))
    base_unk = float(baseline_metrics.get("unknown_recall_at_5pct_fpr", 0.0))
    cand_ece = float(candidate_metrics.get("ece", 1.0))
    base_ece = float(baseline_metrics.get("ece", 1.0))

    passed = (
        cand_fpr <= max_benign_fpr
        and cand_f1 >= min_macro_f1
        and (cand_unk >= base_unk or cand_ece < base_ece)
    )
    reasons = []
    if cand_fpr > max_benign_fpr:
        reasons.append(f"Benign FPR {cand_fpr:.4f} exceeds max {max_benign_fpr:.4f}")
    if cand_f1 < min_macro_f1:
        reasons.append(f"Macro F1 {cand_f1:.4f} below min {min_macro_f1:.4f}")
    if not (cand_unk >= base_unk or cand_ece < base_ece):
        reasons.append("No measurable unknown-threat recall or calibration improvement over baseline")
    return {"passed": passed, "reasons": reasons or ["All validation promotion criteria satisfied"]}


def promote_model(model_version: str, force: bool = False) -> Dict[str, Any]:
    manifest = ensure_baseline_registered()
    if model_version not in manifest["models"]:
        raise KeyError(f"Model version '{model_version}' not found")
    chk = verify_version_integrity(model_version)
    if not chk["ok"]:
        raise ValueError(f"Checksum mismatch on artifacts: {chk['mismatches']}")

    entry = manifest["models"][model_version]
    if not force and entry.get("promotion_status") == "rejected":
        raise ValueError("Candidate failed validation gate; pass force=True only for explicit override.")

    prev = manifest.get("active_version")
    if prev and prev in manifest["models"] and prev != model_version:
        manifest["models"][prev]["promotion_status"] = "rollback_candidate"
        manifest["rollback_version"] = prev

    vdir = ROOT / str(entry["artifact_dir"]).replace("\\", "/")
    for fname in entry.get("artifact_checksums", {}):
        src = vdir / fname
        if src.exists():
            shutil.copy2(src, MODELS_DIR / fname)

    entry["promotion_status"] = "active"
    entry["promoted_at"] = _utc_now()
    manifest["active_version"] = model_version
    _save_manifest(manifest)
    return {"ok": True, "active_version": model_version, "rollback_version": manifest.get("rollback_version")}


def rollback_model() -> Dict[str, Any]:
    manifest = ensure_baseline_registered()
    rb = manifest.get("rollback_version")
    if not rb or rb not in manifest["models"]:
        raise RuntimeError("No rollback candidate version available in registry.")
    return promote_model(rb, force=True)


def get_registry_status() -> Dict[str, Any]:
    manifest = ensure_baseline_registered()
    return {
        "active_version": manifest.get("active_version"),
        "rollback_version": manifest.get("rollback_version"),
        "total_registered_versions": len(manifest.get("models", {})),
        "versions": list(manifest.get("models", {}).values()),
    }
