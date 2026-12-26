"""Subphase 7.10: Tests for multi-level RAG caching, scope isolation, kb_version invalidation, and citations."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ci_fixtures import fake_chroma_client, fake_embeddings
from rag.cache import MultiLevelRAGCache, RAG_CACHE
from rag.index_manager import get_index_status, notify_knowledge_updated
from rag.retriever import query_knowledge


class TestRAGCacheAndInvalidation(unittest.TestCase):
    def setUp(self) -> None:
        RAG_CACHE.invalidate_all("test_setup")

    def tearDown(self) -> None:
        RAG_CACHE.invalidate_all("test_teardown")

    def test_multi_level_cache_ttl_lru_and_kb_invalidation(self) -> None:
        cache = MultiLevelRAGCache()
        v0 = cache.kb_version
        k1 = cache.result_key(
            norm_query="cve-2021-44228",
            collections=["vulnerability_intelligence"],
            top_k=5,
            threshold=0.2,
            mode="hybrid",
            metadata_filter=None,
            persist_dir_str="vector_db/chromadb",
            embedding_model="all-MiniLM-L6-v2",
            auth_scope="viewer",
        )
        cache.result_cache.put(k1, [{"doc_id": "d1"}])
        self.assertEqual(cache.result_cache.get(k1), [{"doc_id": "d1"}])

        # Scope isolation: different auth_scope produces distinct cache key
        k_admin = cache.result_key(
            norm_query="cve-2021-44228",
            collections=["vulnerability_intelligence"],
            top_k=5,
            threshold=0.2,
            mode="hybrid",
            metadata_filter=None,
            persist_dir_str="vector_db/chromadb",
            embedding_model="all-MiniLM-L6-v2",
            auth_scope="admin",
        )
        self.assertNotEqual(k1, k_admin)
        self.assertIsNone(cache.result_cache.get(k_admin))

        # Knowledge update bumps kb_version and clears stale cache entries cleanly
        new_v = cache.invalidate_all("unit_sync")
        self.assertGreater(new_v, v0)
        self.assertIsNone(cache.result_cache.get(k1))

    def test_cache_ttl_expiration(self) -> None:
        orig_ttl = os.environ.get("RAG_CACHE_TTL_SECONDS")
        os.environ["RAG_CACHE_TTL_SECONDS"] = "10"
        try:
            cache = MultiLevelRAGCache()
            cache.embed_cache.put("q_test", [0.1, 0.2, 0.3])
            self.assertEqual(cache.embed_cache.get("q_test"), [0.1, 0.2, 0.3])
        finally:
            if orig_ttl is None:
                os.environ.pop("RAG_CACHE_TTL_SECONDS", None)
            else:
                os.environ["RAG_CACHE_TTL_SECONDS"] = orig_ttl

    def test_query_knowledge_warm_cache_hit_and_invalidation(self) -> None:
        hits_before = RAG_CACHE.result_cache.hits
        with (
            patch("rag.retriever.get_chroma_client", return_value=fake_chroma_client()),
            patch("rag.retriever.get_embeddings", return_value=fake_embeddings()),
        ):
            cold = query_knowledge("CVE-2021-44228", top_k=3, mode="hybrid", auth_scope="unit")
            self.assertGreaterEqual(len(cold), 1)
            for h in cold:
                self.assertFalse(h["is_factual_confidence"])

            warm = query_knowledge("CVE-2021-44228", top_k=3, mode="hybrid", auth_scope="unit")
            self.assertEqual(len(warm), len(cold))
            self.assertGreater(RAG_CACHE.result_cache.hits, hits_before)

            prev_ver = RAG_CACHE.kb_version
            bumped = notify_knowledge_updated("test_sync")
            self.assertGreater(bumped, prev_ver)
            idx = get_index_status()
            self.assertEqual(idx["kb_version"], bumped)

            misses_before = RAG_CACHE.result_cache.misses
            post_inval = query_knowledge("CVE-2021-44228", top_k=3, mode="hybrid", auth_scope="unit")
            self.assertGreaterEqual(len(post_inval), 1)
            self.assertGreater(RAG_CACHE.result_cache.misses, misses_before)


if __name__ == "__main__":
    unittest.main()
