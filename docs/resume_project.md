# CyberSentinel AI — Resume Snippets (Verified Claims Only)

## One-Line Summary
Built **CyberSentinel AI**, a local-first defensive Agentic AI & Enterprise SIEM platform combining FastAPI, LangGraph (8 agents, 15 tools), Hybrid RAG (`ChromaDB` + `BM25`), XGBoost, SQLite WAL, and React/TypeScript.

## Two-Bullet Resume Version
- Architected a stateful multi-agent cybersecurity platform using **LangGraph**, **FastAPI**, **Gemini / deterministic fallback**, and **React TypeScript**, featuring conditional Supervisor routing, SQLite checkpoint interruption/resumption, and human-approved simulation-only containment (`executed=False`).
- Engineered **Hybrid RAG** (`ChromaDB` + `BM25` + exact CVE/MITRE lookup + RRF + 3-tier caching) over **3,199** threat-intelligence documents, cutting warm retrieval latency to **~16 ms**, and hardened persistence/APIs with **SQLite WAL** (`4.36x` write throughput), **RBAC/CSRF/rate limits**, and automated regression suites.

## Four-Bullet Technical Version
- Designed an 8-agent **LangGraph** Supervisor with 15 typed defensive tools, bounded reflection, `ProviderCircuitBreaker` resilience, and Gemini/fallback caching (`9,095 ms` uncached vs `30,976 ms` baseline; `5,134 ms` deterministic fallback).
- Built a **Hybrid RAG** knowledge engine (`all-MiniLM-L6-v2`, `BM25`, exact ID matching, RRF) indexed on `3,199` MITRE ATT&CK, NVD CVE, CISA KEV, OWASP, NIST, and Sigma records (`108.87 ms` cold / `15.99 ms` warm mean latency).
- Implemented leakage-free **XGBoost** & **Isolation Forest** pipelines on `CSE-CIC-IDS2018` (`99.90%` held-out accuracy) plus Leave-One-Capture-Day-Out audits documenting `1.30%` unseen DoS anomaly recall limits without claiming zero-day detection.
- Delivered an enterprise charcoal **React + TypeScript** SIEM (`43.61 kB` entry JS chunk across 18 split chunks), **SQLite WAL** indexing (`0.099 ms` read latency), **PBKDF2 RBAC + CSRF**, Docker Compose/Nginx configs, and **61 backend / 26 frontend tests**.

## Role-Tailored Versions

### GenAI / Agentic AI Developer
- Implemented a dynamic **LangGraph** Supervisor (`29`-field validated state, conditional routing, SQLite checkpoints, human-in-the-loop `interrupt`/`resume`) orchestrating 8 specialized security agents and 15 schema-validated defensive tools.
- Built an evidence-validated **Hybrid RAG** pipeline (`ChromaDB`, `BM25`, exact CVE/MITRE ID lookup, Reciprocal Rank Fusion, 3-tier cache) across `3,199` threat-intel records, cutting cold retrieval latency by **95.07%** and achieving `100%` citation accuracy on benchmark tests.
- Hardened LLM reliability via a thread-safe `ProviderCircuitBreaker`, prompt-injection sanitization, and explicit `llm_agentic` vs `deterministic_fallback` execution tracking.

### AI / ML Engineer
- Trained and registered **XGBoost** (`99.90%` held-out accuracy, `0.99872` weighted F1) and **Isolation Forest** pipelines on `CSE-CIC-IDS2018` using strict feature-vector deduplication and train-only scaling to prevent data leakage.
- Conducted **Leave-One-Capture-Day-Out** and **Leave-One-Family-Out** generalization audits, probability calibration (Isotonic/Sigmoid ECE `0.0009`/`0.0019`), and SHA-256 checksummed model registry governance (`promote`/`rollback`), transparently reporting `1.30%` unseen DoS recall limits.

### Full Stack / DevSecOps Engineer
- Engineered a **FastAPI** + **React/TypeScript/Vite** Enterprise SIEM featuring SSE real-time streams, React Flow agent graphs, ReportLab PDF export, code-split chunks (`43.61 kB` entry JS), and zero console errors across automated Chromium/Edge CDP E2E tests.
- Hardened `92+` routes with PBKDF2-200k auth, single-use bootstrap, RBAC, double-submit `X-CSRF-Token`, `TrustedHostMiddleware`, rate limits, SQLite `WAL` (`25` indexes, online backups), multi-stage non-root Docker/Nginx configs, and GitHub Actions CI/Security workflows.
