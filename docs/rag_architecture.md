# CyberSentinel AI — Hybrid Agentic RAG Architecture

## 1. Knowledge Collections (`3,199` Documents in ChromaDB)
- `mitre_attack`: `750` Enterprise STIX (`v20.1`) technique & mitigation documents.
- `vulnerability_intelligence`: `303` NVD CVE 2.0 structured records.
- `cisa_kev`: `1,850` CISA Known Exploited Vulnerabilities entries.
- `security_policies`: `94` chunked OWASP Top 10 & NIST CSF 2.0 policy excerpts (`700`-token window, `100`-token overlap).
- `detection_rules`: `200` Sigma YAML detection rules.
- `historical_incidents`: `2` validated historical incident records (`agent_memory`).

## 2. Retrieval & Fusion Pipeline (`rag/`)
1. **3-Tier `RAG_CACHE` (`rag/cache.py`)**: Query embeddings, exact identifier hits, and hybrid fused results keyed by `(kb_version, query_hash, collections, top_k)` with `TTL=900s`, `max_entries=1000`, and instant version bump invalidation on knowledge sync/reindex.
2. **Routing & Exact ID Lookup**: Queries matching `CVE-\d{4}-\d+` or MITRE `T\d{4}(?:\.\d{3})?` / `M\d{4}` trigger exact metadata lookup (`rag/retriever.py`).
3. **Hybrid Fusion**: Semantic cosine search (`sentence-transformers/all-MiniLM-L6-v2`) + `rank-bm25` lexical search combined via Reciprocal Rank Fusion (`RRF`).
4. **Sufficiency & Citation Filtering (`rag/relevance.py`)**: Verifies query-intent alignment and rejects unsupported out-of-vocabulary queries with `insufficient_evidence`.

## 3. Verified Phase 7 Benchmarks
- **Cold Uncached (14-query Phase 7 set)**: Mean `108.87 ms`, P95 `138.09 ms` (vs `2,206.64 ms` baseline, **-95.07%**).
- **Warm Cached**: Mean `15.99 ms`, P95 `16.83 ms` (Recall@5 `1.0`, MRR `0.90`, Citation Correctness `1.0`, OOV Handling `1.0`).
