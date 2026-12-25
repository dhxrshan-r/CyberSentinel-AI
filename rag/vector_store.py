"""Persistent ChromaDB vector store management with incremental indexing and duplicate prevention."""

from __future__ import annotations

import json
import os
import time
from contextlib import suppress
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

import chromadb
import yaml
from dotenv import load_dotenv
from langchain_chroma import Chroma
from langchain_core.documents import Document

from rag.document_loader import (
    load_cisa_kev_documents,
    load_historical_incident_documents,
    load_mitre_attack_documents,
    load_nvd_cve_documents,
    load_security_policy_documents,
    load_sigma_rule_documents,
)
from rag.embeddings import get_embeddings

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")
AGENT_CFG_PATH = ROOT / "config" / "agent_config.yaml"

COLLECTIONS = [
    "mitre_attack",
    "vulnerability_intelligence",
    "cisa_kev",
    "security_policies",
    "detection_rules",
    "historical_incidents",
]


def get_persist_directory() -> Path:
    raw = os.getenv("CHROMA_PERSIST_DIRECTORY", "").strip()
    if raw:
        p = Path(raw)
        return p if p.is_absolute() else (ROOT / p)
    with open(AGENT_CFG_PATH, "r", encoding="utf-8") as f:
        rel = yaml.safe_load(f)["rag"]["persist_directory"]
    return ROOT / rel


@lru_cache(maxsize=4)
def _cached_chroma_client(path_str: str) -> chromadb.PersistentClient:
    return chromadb.PersistentClient(path=path_str)


def get_chroma_client(persist_dir: Optional[Path] = None) -> chromadb.PersistentClient:
    target = persist_dir or get_persist_directory()
    target.mkdir(parents=True, exist_ok=True)
    return _cached_chroma_client(str(target.resolve()))


def get_vector_store(collection_name: str, persist_dir: Optional[Path] = None) -> Chroma:
    target = persist_dir or get_persist_directory()
    client = get_chroma_client(target)
    return Chroma(
        client=client,
        collection_name=collection_name,
        embedding_function=get_embeddings(),
        collection_metadata={"hnsw:space": "cosine"},
    )


def _existing_hashes(client: chromadb.PersistentClient, collection_name: str) -> Dict[str, str]:
    col = client.get_or_create_collection(name=collection_name, metadata={"hnsw:space": "cosine"})
    total = col.count()
    if total == 0:
        return {}
    existing: Dict[str, str] = {}
    batch = 5000
    for offset in range(0, total, batch):
        res = col.get(include=["metadatas"], limit=batch, offset=offset)
        for doc_id, meta in zip(res.get("ids", []), res.get("metadatas", [])):
            if meta:
                existing[doc_id] = str(meta.get("content_hash", ""))
    return existing


def index_documents_incremental(
    collection_name: str,
    docs: List[Document],
    persist_dir: Optional[Path] = None,
    batch_size: int = 250,
) -> Dict[str, int]:
    """Index documents into ChromaDB while preventing duplicates via document_id + content_hash."""
    target = persist_dir or get_persist_directory()
    client = get_chroma_client(target)
    existing = _existing_hashes(client, collection_name)
    store = get_vector_store(collection_name, target)

    seen_in_batch: set[str] = set()
    to_upsert: List[Document] = []
    to_ids: List[str] = []
    skipped_duplicates = 0

    for doc in docs:
        doc_id = str(doc.metadata.get("document_id", ""))
        chash = str(doc.metadata.get("content_hash", ""))
        if not doc_id or doc_id in seen_in_batch:
            skipped_duplicates += 1
            continue
        seen_in_batch.add(doc_id)
        if existing.get(doc_id) == chash and chash != "":
            skipped_duplicates += 1
            continue
        to_upsert.append(doc)
        to_ids.append(doc_id)

    for i in range(0, len(to_upsert), batch_size):
        store.add_documents(
            documents=to_upsert[i : i + batch_size],
            ids=to_ids[i : i + batch_size],
        )

    col = client.get_or_create_collection(name=collection_name)
    if len(to_upsert) > 0:
        try:
            from rag.retriever import clear_retriever_cache

            clear_retriever_cache()
        except Exception:
            pass
    return {
        "input_documents": len(docs),
        "indexed_new_or_updated": len(to_upsert),
        "skipped_duplicates": skipped_duplicates,
        "collection_total": col.count(),
    }


def get_collection_stats(persist_dir: Optional[Path] = None) -> Dict[str, Any]:
    target = persist_dir or get_persist_directory()
    if not target.exists():
        return {"status": "not_initialized", "persist_directory": str(target), "total_documents": 0, "collections": {c: 0 for c in COLLECTIONS}}
    client = get_chroma_client(target)
    counts: Dict[str, int] = {}
    for name in COLLECTIONS:
        try:
            col = client.get_or_create_collection(name=name, metadata={"hnsw:space": "cosine"})
            counts[name] = int(col.count())
        except Exception:
            counts[name] = 0
    return {
        "status": "ready" if sum(counts.values()) > 0 else "empty",
        "persist_directory": str(target),
        "total_documents": sum(counts.values()),
        "collections": counts,
    }


def build_knowledge_base(
    collections: Optional[List[str]] = None,
    incremental: bool = True,
    persist_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Load and index all configured cybersecurity knowledge sources into ChromaDB."""
    t0 = time.perf_counter()
    loaders = {
        "mitre_attack": load_mitre_attack_documents,
        "vulnerability_intelligence": load_nvd_cve_documents,
        "cisa_kev": load_cisa_kev_documents,
        "security_policies": load_security_policy_documents,
        "detection_rules": load_sigma_rule_documents,
        "historical_incidents": load_historical_incident_documents,
    }
    targets = collections or list(loaders.keys())
    target_dir = persist_dir or get_persist_directory()

    report: Dict[str, Any] = {}
    for name in targets:
        if name not in loaders:
            continue
        docs = loaders[name]()
        if not incremental:
            client = get_chroma_client(target_dir)
            try:
                client.delete_collection(name)
            except Exception:
                pass
        stats = index_documents_incremental(name, docs, persist_dir=target_dir)
        report[name] = stats

    summary = {
        "built_at": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(time.perf_counter() - t0, 3),
        "persist_directory": str(target_dir),
        "total_indexed_documents": sum(v["collection_total"] for v in report.values()),
        "collections": report,
    }
    meta_out = ROOT / "data" / "metadata" / "vector_db_status.json"
    meta_out.parent.mkdir(parents=True, exist_ok=True)
    meta_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    try:
        from rag.retriever import clear_retriever_cache

        clear_retriever_cache()
    except Exception:
        pass
    return summary
