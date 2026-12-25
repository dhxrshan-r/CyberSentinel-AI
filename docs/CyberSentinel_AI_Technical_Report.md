# CyberSentinel AI — Final Technical Project Report

## 1. Abstract
CyberSentinel AI is a defensive, local-first Agentic AI Security Operations and SIEM investigation platform integrating fast supervised & anomaly machine learning (`XGBoost`, `Isolation Forest`), Hybrid Retrieval-Augmented Generation (`ChromaDB`, `BM25`, Exact-ID lookup, `Reciprocal Rank Fusion`), an eight-agent dynamic `LangGraph` Supervisor orchestration engine, SQLite `WAL` persistence, RBAC + CSRF hardening, and a charcoal Enterprise SIEM frontend built in React and TypeScript. Verified across `61` backend unit/security/recovery/database tests, `26` frontend tests, and automated Edge CDP browser verification (`0` console errors), CyberSentinel AI pairs explainable threat triage with strict human-in-the-loop simulation-only response governance (`executed=False`).

## 2. Introduction
Security Operations Centers face overwhelming alert volumes, fragmented vulnerability feeds, and opaque black-box ML scores. CyberSentinel AI unifies network-flow inference, system log monitoring, threat intelligence retrieval, and structured multi-agent reasoning in a reproducible local-first architecture.

## 3. Problem Statement
Conventional rule engines miss subtle behavioral correlations, while pure LLM wrappers risk hallucination, high latency, unbounded execution loops, and unsafe autonomous remediation. Meanwhile, single-split ML evaluations often mask poor cross-day generalization.

## 4. Project Objectives
1. Acquire and validate real-world public cybersecurity datasets (`CSE-CIC-IDS2018`, `LogHub`, `MITRE ATT&CK`, `NVD CVE`, `CISA KEV`, `OWASP`, `NIST CSF 2.0`, `Sigma`).
2. Prevent data leakage during preprocessing and transparently audit unseen attack generalization.
3. Build a hybrid evidence-grounded Agentic RAG system with citation verification.
4. Implement stateful, bounded LangGraph multi-agent orchestration with human approval checkpoints (`executed=False`).
5. Engineer security hardening, SQLite WAL indexing, latency caching, containerization, CI/CD, and a traditional enterprise SIEM console.

## 5. Existing Approaches
Traditional SIEMs rely heavily on static regex correlation; basic RAG chatbots embed raw JSON blobs without lexical ID matching or sufficiency gating; academic ML prototypes often report optimistic random-split accuracy without Leave-One-Capture-Day-Out audits or SHA-256 model governance.

## 6. Proposed System
CyberSentinel AI combines: (a) a 5-layer unknown-threat detection triage pipeline; (b) Hybrid Vector + BM25 + Exact-ID RAG over `3,199` curated knowledge documents; (c) dynamic LangGraph Supervisor conditional routing across `8` agents and `15` typed defensive tools; (d) `ProviderCircuitBreaker` resilience across Gemini `gemini-3.5-flash-lite`, Ollama, and `deterministic_fallback`; and (e) an Enterprise SIEM React UI.

## 7. Technology Stack
Python `3.10.11` (Windows `.venv`) / Python `3.12-slim` (Docker target), FastAPI `0.162.5`, LangGraph `1.0.1`, LangChain `0.3.30`, ChromaDB `1.5.9`, Sentence-Transformers `all-MiniLM-L6-v2`, Rank-BM25 `0.2.2`, XGBoost `3.2.0`, Scikit-Learn `1.7.2`, ReportLab `4.5.1`, SQLite `WAL`, React `18.3.1`, TypeScript `5.6.3`, Vite `5.x`/Rollup chunks, Tailwind CSS, Recharts, React Flow, Nginx `1.27-alpine`, Docker Compose, GitHub Actions.

## 8. System Requirements
- **Workstation / Single-Host**: 4+ logical CPU cores, 8 GB RAM (verified on `7.24 GB` Windows host), >= 2 GB free disk (`>= 15 GB` for full raw dataset slices), Python `3.10+`, Node.js `>= 18`.

## 9. System Architecture
Modular layers span `monitoring/` (collectors, bounded queue, correlation, alerts), `ml/` (validation, engineered features, calibration, registry), `rag/` (loaders, chunking, vector store, BM25, RRF, 3-tier cache), `agents/` (supervisor, state, checkpointer, approvals, memory, resilience), `security/` (PBKDF2 auth, sessions, CSRF, headers, rate limiter, audit logger), `database/` (WAL, migrations, online backup), `core/` (config, health, metrics, durable job manager), and `frontend/`. See [architecture_diagrams.md](diagrams/architecture_diagrams.md).

## 10. Dataset Acquisition
Downloaded and verified sample/knowledge datasets via `tools/dataset_tools.py` with HTTP Range resume, SHA-256 verification, and ZipSlip checks (`CSE-CIC-IDS2018`, `LogHub`, `MITRE ATT&CK v20.1`, `NVD CVE 2.0`, `CISA KEV`, `OWASP Top 10`, `NIST CSF 2.0`, `Sigma`). `CICIDS2017` (manual UNB registration) and `UNSW-NB15` (HTTP 503) remain documented external blockers.

## 11. Data Preprocessing
Separated incompatible schemas (`cicids2018` `40,277` cleaned rows across 81 features vs. `loghub` `7,535` rows across 14 fields), removed feature-vector duplicates prior to 70/15/15 stratified splitting, and fitted imputers/scalers strictly on training folds.

## 12. ML Methodology
Evaluated XGBoost, Random Forest, Extra Trees, HistGradientBoosting, Logistic Regression, and Isolation Forest. Preserved active registry model `cicids2018-xgboost-v2.0-202612171641` (`99.90%` accuracy, `0.99872` weighted F1) while auditing engineered scale-invariant features (`dst_port` removed), isotonic/sigmoid probability calibration (`ECE 0.0009`), and 5-layer unknown-threat gating.

## 13. RAG Methodology
Indexed `3,199` structured records across 6 collections using `all-MiniLM-L6-v2` + BM25 + exact `CVE`/`MITRE` matching + RRF + `rag/relevance.py` sufficiency gating + `RAG_CACHE`, cutting cold mean latency by **95.07%** (`2,206.64 ms -> 108.87 ms`) and warm cached latency to **`15.99 ms`**.

## 14. Agentic AI Architecture
Dynamic LangGraph Supervisor routes requests conditionally to relevant agents, invokes `15` typed defensive tools, enforces bounded reflection (`MAX_AGENT_STEPS=20`), persists checkpoints in SQLite, pauses for human approval (`executed=False`), and supports Gemini `llm_agentic` (`9,095.31 ms` uncached / `587.17 ms` cached in Subphase 7.3) or automatic `deterministic_fallback` (`5,133.90 ms`).

## 15. Monitoring Implementation
Authorized ingestion supports Windows Event Logs (native Windows only; `unsupported_on_platform` in Linux containers), allowlisted file tailing with rotation tracking, structured API events, and `REPLAY`/`DEMO`-labeled dataset replay fed into a SQLite-backed `EventQueueManager` (`39.68 events/s` up to `5,000` events with `0` silent drops).

## 16. SIEM Frontend
Horizontal top-navigation charcoal SIEM console (`#20232B` / `#171A21`) with KPI cards, Active Alerts, Time/Severity/Breakdown charts, Top Offenses, Recent Incidents, SSE Log Timeline, Monitoring/Replay UI, Approval Gateway, React Flow Agent Graph, RAG/Model Intelligence, PDF Reports, and Settings System Health. Lazy chunking reduced Vite entry JS from `932.47 KB` to **`43.61 kB`** (`18` JS chunks).

## 17. Security Architecture
Zero hardcoded credentials, atomic first-admin bootstrap, PBKDF2-HMAC-SHA256, `401`/`403`/`429` enforcement, double-submit CSRF, `TrustedHostMiddleware`, strict CORS, CSP headers, SSRF URL allowlist, path canonicalization, prompt-injection filtering, secret scan (`clean: true`), and `0` high-severity Bandit issues.

## 18. Performance Optimization
SQLite `WAL` + 25 indexes cut query latency by **88.63%** (`0.871 ms -> 0.099 ms`) and boosted 6-thread writes **4.36x** (`18.95 -> 82.58 wps`). Fixed `O(N^2)` monitoring correlation growth. Added `LLM_CACHE`, HTTP connection reuse, and `RAG_CACHE`.

## 19. Deployment Architecture
Supports native Windows execution and Docker Compose (`compose.yaml` + `compose.production.yaml`, non-root `python:3.12-slim`, `nginx-unprivileged`, SSE-safe proxy config, `init_artifacts.py`, backup/restore/rollback scripts, and GitHub Actions CI/CD workflows). Note: live `docker compose build`/`up` execution remains blocked on this workstation because Docker Desktop's Linux Engine daemon pipe is inactive.

## 20. Testing Methodology
Unit, integration, security, concurrency, recovery, database integrity, isolated deployment E2E (`verify_deployment.py`), backup/restore (`verify_backup_restore.py`), container security static checks (`verify_container_security.py`), TypeScript/ESLint/Vitest, and live Edge CDP browser verification (`verify_phase6_e2e.py`).

## 21. Results and Evaluation
- Pre-Phase-8 regression baseline: `61/61` backend `unittest`, `26/26` frontend `vitest`, `7/7` recovery tests, `44.22 RPS` API throughput at `25` concurrent clients (`0` errors).
- Phase 8 verification: `8/8` security tests passed, `verify_deployment.py` passed (`inv_ms=2793.41`, `executed=False`), `verify_backup_restore.py` passed (`149` investigations, `118` approvals, `3,199` KB docs), `13` browser E2E screenshots with `0` console errors and `0` DOM anomalies.

## 22. Limitations
See `docs/security_limitations.md` and `reports/phase8/remaining_limitations.md`: `1.30%` unseen LODO DoS recall, CICIDS2017/UNSW-NB15 upstream blocks, external Gemini quota rate-limits, `7.24 GB` workstation RAM ceiling, Python `3.10.11` transitive package advisories (`109` unique across `12` packages), single-host SQLite scope, and inactive local Docker Engine daemon.

## 23. Future Enhancements
Migrate SQLite/ChromaDB to PostgreSQL + pgvector for multi-node scaling; rebuild and run containers natively in Python `3.12+` CI runners; evaluate React Router v7 & LangChain 1.x staged upgrades; acquire CICIDS2017/UNSW-NB15 via authorized manual registration for expanded cross-dataset validation.

## 24. Conclusion
CyberSentinel AI demonstrates a verifiable, safety-bounded defensive multi-agent SIEM architecture combining fast ML triage, citation-grounded Hybrid RAG, resilient LangGraph orchestration, and DevSecOps rigor while documenting real generalization and deployment limits honestly.

## 25. References
1. Canadian Institute for Cybersecurity (UNB) — CSE-CIC-IDS2018 Dataset Registry.
2. LogPAI — LogHub System Log Benchmark Repository (`https://github.com/logpai/loghub`).
3. MITRE Corporation — Enterprise ATT&CK STIX Data (`v20.1`).
4. NIST National Vulnerability Database (NVD API 2.0) & Cybersecurity Framework (CSF 2.0).
5. CISA Known Exploited Vulnerabilities (KEV) Catalog & OWASP Top 10 Project & SigmaHQ Rules.
