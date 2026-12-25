"""Knowledge base audit tool: inspects ChromaDB collections, metadata completeness, duplicates, and coverage."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import chromadb

from rag.embeddings import get_embedding_model_name
from rag.vector_store import COLLECTIONS, get_persist_directory

ROOT = Path(__file__).resolve().parent.parent
KNOWLEDGE_DIR = ROOT / "data" / "knowledge"
MANIFEST_PATH = ROOT / "data" / "metadata" / "dataset_manifest.json"
REPORTS_DIR = ROOT / "reports"


def audit_knowledge_base(save_path: Path | None = None) -> Dict[str, Any]:
    """Audit data/knowledge/, dataset_manifest.json, and ChromaDB collections."""
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")) if MANIFEST_PATH.exists() else {}
    pdir = get_persist_directory()
    client = chromadb.PersistentClient(path=str(pdir)) if pdir.exists() else None

    raw_sources: Dict[str, Any] = {}
    if KNOWLEDGE_DIR.exists():
        for sub in sorted([p for p in KNOWLEDGE_DIR.iterdir() if p.is_dir()]):
            files = [p for p in sub.rglob("*") if p.is_file()]
            sha_seen: Dict[str, str] = {}
            dup_files: List[List[str]] = []
            for fp in files:
                h = hashlib.sha256(fp.read_bytes()).hexdigest()
                rel = str(fp.relative_to(ROOT))
                if h in sha_seen:
                    dup_files.append([sha_seen[h], rel])
                else:
                    sha_seen[h] = rel
            raw_sources[sub.name] = {
                "file_count": len(files),
                "total_size_bytes": sum(p.stat().st_size for p in files),
                "duplicate_raw_files": dup_files,
                "manifest_version": manifest.get("knowledge_sources", {}).get(sub.name, {}).get("version"),
                "manifest_status": manifest.get("knowledge_sources", {}).get(sub.name, {}).get("status"),
                "last_synced": manifest.get("knowledge_sources", {}).get(sub.name, {}).get("last_synced"),
            }

    collections_audit: Dict[str, Any] = {}
    total_indexed = 0
    total_empty = 0
    total_missing_url = 0
    total_missing_title = 0
    total_missing_filepath = 0
    total_dup_text = 0

    required_meta_fields = [
        "document_id",
        "source_name",
        "source_url",
        "document_title",
        "dataset_version",
        "cve_id",
        "mitre_technique_id",
        "publication_date",
        "last_updated_date",
        "document_category",
        "severity",
        "content_hash",
        "file_path",
    ]

    if client is not None:
        existing_cols = {c.name for c in client.list_collections()}
        for cname in COLLECTIONS:
            if cname not in existing_cols:
                collections_audit[cname] = {"exists": False, "count": 0}
                continue
            col = client.get_collection(cname)
            cnt = int(col.count())
            total_indexed += cnt
            data = col.get(limit=max(cnt, 1), include=["documents", "metadatas"]) if cnt > 0 else {"documents": [], "metadatas": []}
            docs = data.get("documents", []) or []
            metas = data.get("metadatas", []) or []

            empty_cnt = 0
            missing_url = 0
            missing_title = 0
            missing_fp = 0
            seen_text_hashes: set[str] = set()
            dup_text = 0
            missing_fields_summary: Dict[str, int] = {f: 0 for f in required_meta_fields}

            for d, m in zip(docs, metas):
                txt = (d or "").strip()
                if not txt:
                    empty_cnt += 1
                th = hashlib.sha256(txt.encode("utf-8", errors="ignore")).hexdigest()
                if th in seen_text_hashes:
                    dup_text += 1
                else:
                    seen_text_hashes.add(th)

                meta = m or {}
                if not meta.get("source_url"):
                    missing_url += 1
                if not meta.get("document_title"):
                    missing_title += 1
                if not meta.get("file_path"):
                    missing_fp += 1
                for f in required_meta_fields:
                    if f not in meta:
                        missing_fields_summary[f] += 1

            total_empty += empty_cnt
            total_missing_url += missing_url
            total_missing_title += missing_title
            total_missing_filepath += missing_fp
            total_dup_text += dup_text

            collections_audit[cname] = {
                "exists": True,
                "count": cnt,
                "empty_chunks": empty_cnt,
                "duplicate_text_chunks": dup_text,
                "missing_source_url": missing_url,
                "missing_document_title": missing_title,
                "missing_file_path": missing_fp,
                "missing_schema_keys": {k: v for k, v in missing_fields_summary.items() if v > 0},
            }

    coverage_notes = [
        "NVD CVE collection contains a bounded API subset (sample profile), not the entire historical NVD catalog (~250k+ CVEs).",
        "Sigma detection rules contain a prioritized subset (200 rules in sample profile) rather than the full SigmaHQ repository.",
        "MITRE ATT&CK Enterprise indexes active (non-revoked, non-deprecated) attack-pattern techniques and course-of-action mitigations.",
        "Historical incidents collection initially contains curated baseline summaries and grows as analysts approve incidents.",
    ]

    report = {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "persist_directory": str(pdir),
        "embedding_model": get_embedding_model_name(),
        "total_indexed_documents": total_indexed,
        "issues_detected": {
            "empty_chunks": total_empty,
            "duplicate_text_chunks": total_dup_text,
            "missing_source_url": total_missing_url,
            "missing_document_title": total_missing_title,
            "missing_file_path": total_missing_filepath,
            "duplicate_raw_files": sum(len(v["duplicate_raw_files"]) for v in raw_sources.values()),
        },
        "raw_knowledge_sources": raw_sources,
        "collections": collections_audit,
        "coverage_limitations": coverage_notes,
    }

    target = save_path or (REPORTS_DIR / "knowledge_audit.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    out = audit_knowledge_base()
    print(json.dumps({"total_indexed": out["total_indexed_documents"], "issues": out["issues_detected"]}, indent=2))
