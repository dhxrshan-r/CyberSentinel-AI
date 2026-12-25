"""Advanced hybrid retrieval: ChromaDB vector search + BM25 + exact ID lookup + RRF reranking."""

from __future__ import annotations

import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from rank_bm25 import BM25Okapi

from rag.cache import RAG_CACHE
from rag.embeddings import get_embedding_model_name, get_embeddings
from rag.relevance import assess_hit_relevance, classify_query_intent
from rag.vector_store import COLLECTIONS, get_chroma_client, get_persist_directory

ROOT = Path(__file__).resolve().parent.parent
AGENT_CFG_PATH = ROOT / "config" / "agent_config.yaml"
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
MITRE_RE = re.compile(r"\b(?:T\d{4}(?:\.\d{3})?|M\d{4})\b", re.I)
TOKEN_RE = re.compile(r"[a-z0-9_.-]+")


def _tokenize(text: str) -> List[str]:
    return TOKEN_RE.findall((text or "").lower())


def _load_rag_defaults() -> Dict[str, Any]:
    with open(AGENT_CFG_PATH, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)["rag"]
    env_topk = os.getenv("RAG_TOP_K", "").strip()
    if env_topk.isdigit():
        cfg["top_k"] = int(env_topk)
    return cfg


@lru_cache(maxsize=16)
def _load_bm25_index(persist_dir_str: str, collection_name: str) -> Tuple[Optional[BM25Okapi], List[str], List[str], List[Dict[str, Any]]]:
    client = get_chroma_client(Path(persist_dir_str))
    try:
        col = client.get_collection(collection_name)
    except Exception:
        return None, [], [], []
    cnt = col.count()
    if cnt == 0:
        return None, [], [], []
    data = col.get(limit=cnt, include=["documents", "metadatas"])
    ids = data.get("ids", []) or []
    docs = data.get("documents", []) or []
    metas = data.get("metadatas", []) or []
    tokenized = [_tokenize(d or "") for d in docs]
    bm25 = BM25Okapi(tokenized) if tokenized else None
    return bm25, ids, docs, metas


def clear_retriever_cache() -> None:
    _load_bm25_index.cache_clear()
    RAG_CACHE.invalidate_all("reindex")


def _matches_filter(meta: Dict[str, Any], flt: Optional[Dict[str, Any]]) -> bool:
    if not flt:
        return True
    for k, v in flt.items():
        if str(meta.get(k, "")).lower() != str(v).lower():
            return False
    return True


def _build_hit(
    col_name: str,
    doc_id: str,
    content: str,
    meta: Dict[str, Any],
    vector_sim: float = 0.0,
    bm25_score: float = 0.0,
    rrf_score: float = 0.0,
    retrieval_score: float = 0.0,
    mode: str = "hybrid",
) -> Dict[str, Any]:
    return {
        "collection": col_name,
        "document_id": meta.get("document_id", doc_id),
        "document_title": meta.get("document_title", meta.get("source_name", doc_id)),
        "source_name": meta.get("source_name", col_name),
        "source_url": meta.get("source_url", ""),
        "file_path": meta.get("file_path", ""),
        "cve_id": meta.get("cve_id", ""),
        "mitre_technique_id": meta.get("mitre_technique_id", ""),
        "severity": meta.get("severity", ""),
        "document_category": meta.get("document_category", ""),
        "dataset_version": meta.get("dataset_version", ""),
        "publication_date": meta.get("publication_date", ""),
        "last_updated_date": meta.get("last_updated_date", ""),
        "similarity": round(float(retrieval_score), 4),
        "retrieval_score": round(float(retrieval_score), 4),
        "vector_similarity": round(float(vector_sim), 4),
        "bm25_score": round(float(bm25_score), 4),
        "rrf_score": round(float(rrf_score), 5),
        "retrieval_mode": mode,
        "is_factual_confidence": False,
        "content": content,
    }


def query_knowledge(
    query: str,
    collections: Optional[List[str]] = None,
    top_k: Optional[int] = None,
    similarity_threshold: Optional[float] = None,
    metadata_filter: Optional[Dict[str, Any]] = None,
    persist_dir: Optional[Path] = None,
    mode: str = "hybrid",
    auth_scope: str = "public",
    use_cache: bool = True,
) -> List[Dict[str, Any]]:
    """Execute hybrid (Vector + BM25 + Exact ID + RRF) or single-mode retrieval with multi-level caching & citations."""
    if not query or not query.strip():
        return []

    t0 = time.perf_counter()
    cfg = _load_rag_defaults()
    k = top_k or int(cfg.get("top_k", 5))
    thresh = similarity_threshold if similarity_threshold is not None else float(cfg.get("similarity_threshold", 0.25))
    target_collections = [c for c in (collections or COLLECTIONS) if c in COLLECTIONS]
    pdir = (persist_dir or get_persist_directory()).resolve()
    pdir_str = str(pdir)
    emb_name = get_embedding_model_name()
    norm_q = RAG_CACHE.normalize_query(query)

    res_cache_key = RAG_CACHE.result_key(
        norm_query=norm_q,
        collections=target_collections,
        top_k=k,
        threshold=thresh,
        mode=mode,
        metadata_filter=metadata_filter,
        persist_dir_str=pdir_str,
        embedding_model=emb_name,
        auth_scope=auth_scope,
    )
    if use_cache:
        cached_hits = RAG_CACHE.result_cache.get(res_cache_key)
        if cached_hits is not None:
            warm_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return [{**h, "retrieval_latency_ms": warm_ms, "cache_hit": True} for h in cached_hits]

    client = get_chroma_client(pdir)
    cve_match = CVE_RE.search(query)
    mitre_match = MITRE_RE.search(query)
    requested_cve = cve_match.group(0).upper() if cve_match else ""
    requested_mitre = mitre_match.group(0).upper() if mitre_match else ""
    q_intent_info = classify_query_intent(query)
    query_tokens = _tokenize(query)

    q_embed = None
    if mode in {"hybrid", "vector"}:
        emb_key = RAG_CACHE.embedding_key(norm_q, emb_name)
        q_embed = RAG_CACHE.embed_cache.get(emb_key) if use_cache else None
        if q_embed is None:
            q_embed = get_embeddings().embed_query(query)
            if use_cache:
                RAG_CACHE.embed_cache.put(emb_key, q_embed)

    # Candidate pool keyed by (collection, doc_id)
    candidates: Dict[Tuple[str, str], Dict[str, Any]] = {}
    candidate_k = max(k * 3, 12)
    rrf_k = 60.0

    def _search_collection(col_name: str) -> List[Dict[str, Any]]:
        local_hits: Dict[Tuple[str, str], Dict[str, Any]] = {}
        try:
            col = client.get_collection(col_name)
            total_in_col = col.count()
        except Exception:
            return []
        if total_in_col == 0:
            return []

        # 1. Exact identifier lookup (cached by identifier + collection + kb_version)
        if mode in {"hybrid", "exact"} and metadata_filter is None:
            exact_filters: List[Tuple[str, Dict[str, Any]]] = []
            if requested_cve:
                exact_filters.append((requested_cve, {"cve_id": requested_cve}))
            if requested_mitre:
                exact_filters.append((requested_mitre, {"mitre_technique_id": requested_mitre}))
                if requested_mitre.startswith("M"):
                    exact_filters.append((f"mit::{requested_mitre}", {"document_id": f"mitre_mitigation::{requested_mitre}"}))
            for tok_id, flt in exact_filters:
                ex_key = RAG_CACHE.exact_key(tok_id, [col_name], pdir_str)
                ex_rows = RAG_CACHE.exact_cache.get(ex_key) if use_cache else None
                if ex_rows is None:
                    try:
                        got = col.get(where=flt, limit=k, include=["documents", "metadatas"])
                        ex_rows = [
                            (doc_id, doc_txt or "", meta or {})
                            for doc_id, doc_txt, meta in zip(got.get("ids", []), got.get("documents", []), got.get("metadatas", []))
                        ]
                        if use_cache:
                            RAG_CACHE.exact_cache.put(ex_key, ex_rows)
                    except Exception:
                        ex_rows = []
                for doc_id, doc_txt, meta in ex_rows:
                    ck = (col_name, doc_id)
                    entry = local_hits.setdefault(
                        ck,
                        {"col": col_name, "id": doc_id, "doc": doc_txt, "meta": meta, "vec_sim": 0.0, "bm25": 0.0, "rrf": 0.0, "exact": False},
                    )
                    entry["exact"] = True
                    entry["rrf"] += 1.0 / (rrf_k + 1.0)

        # 2. Vector semantic retrieval
        if mode in {"hybrid", "vector"} and q_embed is not None:
            try:
                q_kwargs: Dict[str, Any] = {
                    "query_embeddings": [q_embed],
                    "n_results": min(candidate_k, total_in_col),
                    "include": ["documents", "metadatas", "distances"],
                }
                if metadata_filter:
                    q_kwargs["where"] = metadata_filter
                res = col.query(**q_kwargs)
                ids_list = (res.get("ids") or [[]])[0]
                docs_list = (res.get("documents") or [[]])[0]
                metas_list = (res.get("metadatas") or [[]])[0]
                dists_list = (res.get("distances") or [[]])[0]
                for rank, (doc_id, doc_txt, meta, dist) in enumerate(zip(ids_list, docs_list, metas_list, dists_list), start=1):
                    sim = max(0.0, min(1.0, 1.0 - float(dist)))
                    ck = (col_name, doc_id)
                    entry = local_hits.setdefault(
                        ck,
                        {"col": col_name, "id": doc_id, "doc": doc_txt or "", "meta": meta or {}, "vec_sim": 0.0, "bm25": 0.0, "rrf": 0.0, "exact": False},
                    )
                    entry["vec_sim"] = max(entry["vec_sim"], sim)
                    entry["rrf"] += 1.0 / (rrf_k + rank)
            except Exception:
                pass

        # 3. BM25 keyword retrieval (index reused via @lru_cache)
        if mode in {"hybrid", "bm25"} and query_tokens:
            bm25, b_ids, b_docs, b_metas = _load_bm25_index(pdir_str, col_name)
            if bm25 is not None:
                scores = bm25.get_scores(query_tokens)
                ranked_idx = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)
                bm25_rank = 0
                for idx in ranked_idx:
                    sc = float(scores[idx])
                    if sc <= 0.0:
                        break
                    meta = b_metas[idx] or {}
                    if not _matches_filter(meta, metadata_filter):
                        continue
                    bm25_rank += 1
                    doc_id = b_ids[idx]
                    ck = (col_name, doc_id)
                    entry = local_hits.setdefault(
                        ck,
                        {"col": col_name, "id": doc_id, "doc": b_docs[idx] or "", "meta": meta, "vec_sim": 0.0, "bm25": 0.0, "rrf": 0.0, "exact": False},
                    )
                    entry["bm25"] = max(entry["bm25"], sc)
                    entry["rrf"] += 1.0 / (rrf_k + bm25_rank)
                    if bm25_rank >= candidate_k:
                        break
        return list(local_hits.values())

    if len(target_collections) > 1:
        with ThreadPoolExecutor(max_workers=min(4, len(target_collections))) as pool:
            for col_entries in pool.map(_search_collection, target_collections):
                for entry in col_entries:
                    key = (entry["col"], entry["id"])
                    if key not in candidates:
                        candidates[key] = entry
                    else:
                        candidates[key]["vec_sim"] = max(candidates[key]["vec_sim"], entry["vec_sim"])
                        candidates[key]["bm25"] = max(candidates[key]["bm25"], entry["bm25"])
                        candidates[key]["rrf"] += entry["rrf"]
                        candidates[key]["exact"] = candidates[key]["exact"] or entry["exact"]
    else:
        for col_name in target_collections:
            for entry in _search_collection(col_name):
                candidates[(entry["col"], entry["id"])] = entry

    if not candidates:
        if use_cache:
            RAG_CACHE.result_cache.put(res_cache_key, [])
        return []

    max_bm25 = max((c["bm25"] for c in candidates.values()), default=1.0) or 1.0
    max_rrf = max((c["rrf"] for c in candidates.values()), default=1.0) or 1.0
    q_token_set = set(query_tokens)

    scored_hits: List[Dict[str, Any]] = []
    for c in candidates.values():
        vec_sim = c["vec_sim"]
        bm25_norm = c["bm25"] / max_bm25 if max_bm25 > 0 else 0.0
        rrf_norm = c["rrf"] / max_rrf if max_rrf > 0 else 0.0

        # Lightweight lexical title/content overlap rerank signal
        title_tokens = set(_tokenize(str(c["meta"].get("document_title", ""))))
        title_overlap = (len(q_token_set & title_tokens) / max(len(q_token_set), 1)) if q_token_set else 0.0

        if mode == "vector":
            final_score = vec_sim
            passes = vec_sim >= thresh
        elif mode == "bm25":
            final_score = bm25_norm
            passes = c["bm25"] > 0 and bm25_norm >= min(thresh, 0.15)
        elif mode == "exact":
            final_score = 1.0 if c["exact"] else 0.0
            passes = c["exact"]
        else:
            rel_eval = assess_hit_relevance(
                q_intent_info,
                str(c["meta"].get("document_title", "")),
                c["doc"],
                c["meta"],
                vec_sim,
                bool(c["exact"]),
            )
            sem_gate = min(1.0, vec_sim / 0.45)
            kw_cov = float(rel_eval["keyword_coverage"])
            base_hybrid = (
                (0.50 * vec_sim)
                + (0.20 * rrf_norm * sem_gate)
                + (0.10 * bm25_norm * sem_gate)
                + (0.10 * title_overlap)
                + (0.10 * kw_cov)
            )
            final_score = max(base_hybrid, 0.96) if c["exact"] else min(1.0, base_hybrid)
            passes = bool(rel_eval["relevant"]) and (c["exact"] or (vec_sim >= max(thresh, 0.30) and final_score >= max(thresh, 0.32)))

        if not passes:
            continue

        hit = _build_hit(
            col_name=c["col"],
            doc_id=c["id"],
            content=c["doc"],
            meta=c["meta"],
            vector_sim=vec_sim,
            bm25_score=c["bm25"],
            rrf_score=c["rrf"],
            retrieval_score=final_score,
            mode=mode,
        )
        hit["exact_match"] = bool(c["exact"])
        if mode == "hybrid":
            hit["keyword_coverage"] = rel_eval["keyword_coverage"]
            hit["query_intent"] = q_intent_info["intent"]
        scored_hits.append(hit)

    scored_hits.sort(key=lambda x: x["retrieval_score"], reverse=True)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    top_hits = scored_hits[:k]
    for h in top_hits:
        h["retrieval_latency_ms"] = elapsed_ms
        h["cache_hit"] = False
    if use_cache:
        RAG_CACHE.result_cache.put(res_cache_key, [dict(h) for h in top_hits])
    return top_hits
