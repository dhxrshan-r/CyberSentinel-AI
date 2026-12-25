"""Artifact initialization and integrity verification before container or native startup."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from core.config import get_storage_paths, validate_runtime_config


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_and_initialize_artifacts(*, init_demo_fixture: bool = False) -> Dict[str, Any]:
    cfg = validate_runtime_config()
    paths = get_storage_paths()

    for key, p in paths.items():
        target_dir = p if key.endswith("_directory") else p.parent
        target_dir.mkdir(parents=True, exist_ok=True)

    # Validate active ML model registry checksums without re-training
    reg_path = paths["model_registry_path"]
    models_dir = paths["models_directory"]
    ml_report: Dict[str, Any] = {"registry_exists": reg_path.exists(), "checksums_ok": False, "details": {}}

    if reg_path.exists():
        manifest = json.loads(reg_path.read_text(encoding="utf-8"))
        active_ver = manifest.get("active_version")
        entry = (manifest.get("models") or {}).get(active_ver or "", {})
        checksums = entry.get("artifact_checksums") or {}
        raw_art_dir = str(entry.get("artifact_dir") or "").replace("\\", "/")
        art_dir = Path(raw_art_dir) if raw_art_dir else (models_dir / "registry" / str(active_ver))
        if not art_dir.is_absolute():
            art_dir = ROOT / art_dir

        mismatches = []
        verified = []
        for fname, expected in checksums.items():
            candidate = art_dir / fname if (art_dir / fname).exists() else (models_dir / fname)
            if not candidate.exists():
                mismatches.append({"file": fname, "error": "missing"})
            else:
                actual = _sha256_file(candidate)
                if actual != expected:
                    mismatches.append({"file": fname, "error": "checksum_mismatch"})
                else:
                    verified.append(fname)
        ml_report = {
            "registry_exists": True,
            "active_version": active_ver,
            "verified_files": verified,
            "mismatches": mismatches,
            "checksums_ok": len(mismatches) == 0 and len(verified) > 0,
        }
    else:
        schema_ok = (models_dir / "feature_schema.json").exists()
        ml_report = {"registry_exists": False, "feature_schema_exists": schema_ok, "checksums_ok": False}

    # Check ChromaDB persistence non-destructively (never force reindex on startup)
    chroma_dir = paths["chroma_persist_directory"]
    chroma_sqlite = chroma_dir / "chroma.sqlite3"
    kb_report: Dict[str, Any] = {
        "persist_directory": str(chroma_dir),
        "chroma_sqlite_present": chroma_sqlite.exists(),
    }
    if chroma_sqlite.exists():
        from rag.vector_store import get_collection_stats

        kb_report["collection_stats"] = get_collection_stats()

    # Initialize SQLite tables idempotently (preserves existing data)
    import app as app_mod

    db_already_existed = paths["database_path"].exists()
    app_mod.DB = paths["database_path"]
    app_mod.init()

    demo_seeded = False
    if init_demo_fixture and not db_already_existed:
        fixture = ROOT / "data" / "demo.csv"
        if fixture.exists():
            app_mod.ingest(fixture.read_text(encoding="utf-8"))
            demo_seeded = True

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "app_env": cfg["app_env"],
        "ml_artifacts": ml_report,
        "knowledge_base": kb_report,
        "database": {"path": str(paths["database_path"]), "preexisting": db_already_existed, "demo_seeded": demo_seeded},
        "ok": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and initialize persistent CyberSentinel AI artifacts.")
    parser.add_argument("--demo-fixture", action="store_true", help="Seed lightweight demo CSV only into an empty database.")
    args = parser.parse_args()
    out = verify_and_initialize_artifacts(init_demo_fixture=args.demo_fixture)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
