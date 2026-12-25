"""Subphase 7.4: Pre-warmed BM25 & exact CVE/MITRE identifier index manager for ChromaDB collections."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from rag.cache import RAG_CACHE
from rag.embeddings import get_embeddings
from rag.vector_store import COLLECTIONS, get_chroma_client, get_persist_directory

_WARM_LOCK = threading.RLock()
_WARMED_DIRS: set[str] = set()


def warm_rag_indexes(persist_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Pre-load embedding model, ChromaDB collections, and BM25 indexes into memory once."""
    from rag.retriever import _load_bm25_index

    pdir = (persist_dir or get_persist_directory()).resolve()
    pdir_str = str(pdir)
    get_embeddings()
    client = get_chroma_client(pdir)
    counts: Dict[str, int] = {}
    for col_name in COLLECTIONS:
        try:
            col = client.get_collection(col_name)
            cnt = int(col.count())
        except Exception:
            cnt = 0
        counts[col_name] = cnt
        if cnt > 0:
            _load_bm25_index(pdir_str, col_name)
    with _WARM_LOCK:
        _WARMED_DIRS.add(pdir_str)
    return {"persist_directory": pdir_str, "collections": counts, "total_documents": sum(counts.values())}


def get_index_status(persist_dir: Optional[Path] = None) -> Dict[str, Any]:
    pdir = (persist_dir or get_persist_directory()).resolve()
    pdir_str = str(pdir)
    with _WARM_LOCK:
        warmed = pdir_str in _WARMED_DIRS
    return {
        "persist_directory": pdir_str,
        "indexes_warmed": warmed,
        "kb_version": RAG_CACHE.kb_version,
        "cache": RAG_CACHE.stats(),
    }


def notify_knowledge_updated(reason: str = "sync") -> int:
    with _WARM_LOCK:
        _WARMED_DIRS.clear()
    return RAG_CACHE.invalidate_all(reason=reason)
