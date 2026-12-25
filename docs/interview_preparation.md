# CyberSentinel AI — Technical Interview Preparation Guide

## Part 1: Project Explanations (By Time Budget)
- **30-Second Pitch**: "CyberSentinel AI is a local-first defensive cybersecurity investigation and Enterprise SIEM platform. It combines XGBoost and Isolation Forest ML detection, Hybrid RAG over 3,199 MITRE/NVD/CISA/Sigma records, an eight-agent LangGraph Supervisor with human approval gates, and a React TypeScript SIEM UI backed by SQLite WAL and FastAPI."
- **1-Minute Explanation**: Add latency & safety highlights: Hybrid RAG cuts cold mean latency by 95% (`108.87 ms`) and warm latency to `15.99 ms`; SQLite WAL + 25 indexes accelerate reads by 88.6% (`0.099 ms`); all defensive responses remain strictly simulation-only (`executed=False`) with automatic `ProviderCircuitBreaker` failover between Gemini and `deterministic_fallback`.
- **2-Minute Technical Walkthrough**: Cover data separation (`CSE-CIC-IDS2018` vs `LogHub`), feature-vector deduplication before splitting, dynamic conditional LangGraph routing across 15 typed tools, SQLite checkpoints + `interrupt`/`Command(resume=...)` human approvals, PBKDF2 RBAC + CSRF, and the Phase 8 Docker/Nginx/GitHub Actions DevSecOps pipeline.
- **5-Minute Deep Dive**: Walk sequentially through Ingestion -> ML/5-Layer Unknown Detection (`1.30%` LODO DoS honesty) -> Correlation -> Dynamic Supervisor -> Hybrid RAG + Relevance Validation -> Risk & Response -> Human Approval -> ReportLab PDF -> Security Hardening & Verification (`61+` backend / `26` frontend / live CDP browser tests).

---

## Part 2: 62 Technical & Scenario Interview Questions & Answers

### Python, FastAPI & REST Architecture
1. **Why choose FastAPI over Flask or Django?** Native Pydantic v2 validation, OpenAPI schema generation (`95` documented routes), clean `Depends` RBAC injection, async SSE `StreamingResponse`, and ASGI lifespan hooks for orderly shutdown.
2. **How do FastAPI `lifespan` hooks prevent resource leaks?** Startup validates runtime config (`core/config.py`), initializes SQLite WAL & migrations, and shutdown calls `shutdown_job_managers()` and `shutdown_monitoring_services()` so background executors drain cleanly without orphaned threads (`ERR-7.9-02`).
3. **How do you implement SSE reliably behind Nginx?** Disable buffering (`proxy_buffering off`, `proxy_cache off`), set `proxy_read_timeout 3600s`, use HTTP/1.1 with `Connection ""`, and pair the React `useEventStream` hook with exponential backoff and `200`-ID deduplication.
4. **How are long-running tasks isolated from HTTP latency?** Submitted to `DurableJobManager` backed by a bounded `ThreadPoolExecutor` and SQLite `background_jobs` persistence with cooperative cancellation flags.
5. **Why separate `/healthz` and `/readyz` from `/api/system/health`?** Container orchestrators and Nginx probes require minimal unauthenticated boolean readiness checks without exposing internal DB paths, cache stats, or telemetry.

### React, TypeScript & Performance
6. **How did you cut the frontend entry bundle from 932 KB to 43.61 KB?** Route-level `React.lazy` + `Suspense`, lazy loading `@xyflow/react` (`AgentWorkflowGraph`), and `manualChunks` in `vite.config.ts`, producing `18` JS chunks (`687.08 kB` initial preload, `273.48 kB` deferred lazy chunks).
7. **Notice the nuance: why distinguish entry chunk reduction (-95.32%) from total JS?** Because vendor charts/router chunks still load in initial preload (`687.08 kB` raw / `194.46 kB` gzip) while entry bootstrap is `43.61 kB`; honest engineering avoids conflating entry chunk size with total payload.
8. **How did you solve `ERR-FE-01` (`localStorage.clear` undefined in Vitest)?** Built an isolated standards-compliant `MemoryStorage` in `frontend/src/test/setup.ts` resetting state per test (`beforeEach`/`afterEach`), keeping all auth tests enabled without relaxing assertions.
9. **How does the frontend protect cookie sessions against CSRF?** `client.ts` reads the CSRF token and injects `X-CSRF-Token` on all mutating `POST/PUT/PATCH/DELETE` requests while clearing TanStack Query cache on logout (`qc.clear()`).
10. **Why preserve a charcoal top-nav SIEM layout instead of a modern SaaS sidebar?** Security Operations engineers scan dense alert tables, severity cards, and timelines simultaneously; preserving horizontal top-nav enterprise SIEM ergonomics maximizes information density at `1366x768`.

### Machine Learning, Leakage, Calibration & Unknown Threats
11. **How did you prevent data leakage in `CSE-CIC-IDS2018`?** Deduplicated rows strictly on feature vectors BEFORE the 70/15/15 split and fitted `SimpleImputer(median)` and `StandardScaler` exclusively on the training split.
12. **Why keep `CSE-CIC-IDS2018` (81 features) separate from `LogHub` (14 fields)?** Merging incompatible network-flow and system-log schemas creates sparse missing-value artifacts and spurious label correlations.
13. **Why did you test removing `dst_port` in Phase 7.2?** Destination ports can act as capture-day dataset shortcuts; testing engineered scale-invariant flow ratios isolates true behavioral generalization.
14. **How does the 5-layer unknown-threat detector work?** Layer 1 XGBoost -> Layer 2 Benign-trained Isolation Forest + Robust MAD + One-Class SVM -> Layer 3 Defensive rules -> Layer 4 Temperature calibration & entropy OOD check -> Layer 5 LangGraph investigation.
15. **What is probability calibration and what did Isotonic/Sigmoid achieve?** Calibration aligns predicted confidence with empirical accuracy; on engineered XGBoost, Isotonic calibration achieved `ECE = 0.0009` and `Brier = 0.00064`.
16. **Can CyberSentinel AI detect zero-day attacks reliably? Why or why not?** No. Leave-One-Capture-Day-Out evaluation on `Friday-16-02-2018` (`DoS`) scored only **`1.30%` recall** at 5% validation FPR (`AUC = 0.02599`). That is why unknown/uncertain outputs escalate to human review rather than claiming zero-day immunity.
17. **Why wasn't the candidate engineered model auto-promoted over `cicids2018-xgboost-v2.0-202612171641`?** Promotion requires stronger cross-day validation evidence and explicit `Administrator` approval via `/api/models/{version}/promote`; preserving the audited baseline prevents premature regressions.
18. **Why use Isolation Forest alongside XGBoost?** Supervised XGBoost excels on known classes (`0.0034 ms/sample` core inference) while Isolation Forest scores distance from normal benign baselines without needing labeled attack examples.
19. **How do you verify ML model integrity before inference or promotion?** SHA-256 checksum verification (`verify_version_integrity` and `deploy/scripts/init_artifacts.py`) against `models/registry/registry_manifest.json`.
20. **How are unbalanced classes measured accurately?** Reporting Macro F1, Weighted F1, Benign FPR, FNR, and confusion matrices rather than accuracy alone.

### Hybrid RAG, ChromaDB, Embeddings & BM25
21. **Why Hybrid RAG instead of vector search alone?** Semantic embeddings struggle on exact tokens like `CVE-2021-44228` or MITRE `T1110.001`; combining ChromaDB cosine similarity, BM25 lexical matching, and exact ID lookup covers both concepts and identifiers.
22. **How does Reciprocal Rank Fusion (RRF) combine rankings?** `score = sum(1 / (k + rank_i))`, normalizing incompatible cosine distance vs BM25 TF-IDF scales without brittle manual weight tuning.
23. **Why embed structured MITRE/CVE/Sigma records instead of raw files?** Raw JSON/YAML files dilute semantic signals with syntax tokens; extracting technique IDs, titles, descriptions, mitigations, and URLs ensures crisp citations.
24. **How did you reduce RAG cold latency by 95.07% and warm latency to 15.99 ms?** Index/embedding warmup (`get_embeddings()`), lightweight metadata health checks (`ERR-7.9-03`), and the 3-tier `RAG_CACHE` (embeddings, exact IDs, hybrid results) invalidated atomically via `kb_version`.
25. **How does `rag/relevance.py` prevent hallucinated answers on OOV queries?** Checks query intent and keyword/citation sufficiency thresholds, returning `insufficient_evidence` instead of forcing irrelevant chunks into LLM prompts.
26. **Which embedding model is used and how is offline execution handled?** `sentence-transformers/all-MiniLM-L6-v2` running locally on CPU with automatic `HF_HUB_OFFLINE` fallback once cached.
27. **How is duplicate indexing prevented during knowledge sync?** Content-hash deduplication paired with incremental NVD `lastModStartDate` tracking.

### Agentic AI, LangGraph, Checkpointing & Failure Recovery
28. **Why a Dynamic LangGraph Supervisor over sequential LangChain agents?** Vulnerability lookups (`CVE-2021-44228`) don't need Log Analysis or ML flow inference; conditional routing cuts unnecessary tool/LLM latency while recording exact execution paths.
29. **How is shared agent state protected from overwrites?** Validated 29-field `InvestigationState` schema (`agents/state.py`) checks allowed transitions and merges lists cleanly rather than overwriting sibling agent outputs.
30. **How are infinite agent loops prevented?** Hard bounds: `MAX_AGENT_STEPS=20`, `MAX_RETRIEVAL_RETRIES=3`, `MAX_PLAN_REVISIONS=3`, `MAX_TOOL_RETRIES=2`, `INVESTIGATION_TIMEOUT_SECONDS=120`.
31. **Why typed defensive tools (`tools/registry.py`) instead of LLM code execution?** Restricts agents to 15 audited functions with Pydantic input/output schemas, permission tags, timeouts, and zero arbitrary OS shell access.
32. **How does human-in-the-loop pause and resume work?** LangGraph persists `lg_checkpoints`/`lg_blobs`/`lg_writes` in SQLite via `interrupt`, pauses at `waiting_for_approval`, and resumes cleanly with `Command(resume=decision)` when `/api/approvals/{id}/decision` is called.
33. **How do you guarantee defensive actions never alter real hosts?** Every approval decision returns `executed=False`, and `core/config.py` refuses startup if `ENABLE_REAL_RESPONSES=true`.
34. **How does `ProviderCircuitBreaker` handle Gemini rate-limit or timeout failures?** Tracks consecutive errors (`CLOSED -> OPEN`), fast-fails to `deterministic_fallback` (`0` LLM calls), probes safely once after `recovery_timeout_sec` (`HALF_OPEN` single-flight `_probe_in_flight`), and closes on success.
35. **How do you distinguish AI execution from rule-based execution?** Every investigation explicitly records `execution_mode`: `llm_agentic`, `hybrid_execution`, or `deterministic_fallback` in DB records, traces, and the SIEM UI.
36. **How is `LLM_CACHE` safe for dynamic investigations?** Keyed on `(provider, model, prompt_hash, schema)` with `600s` TTL (`LLM_CACHE_ENABLED=true`) and bypassed when circuit recovery probes run.
37. **What happens if an application crashes mid-investigation?** `DurableJobManager.reconcile_interrupted_jobs()` marks orphaned running jobs cleanly, and `agents/checkpointer.py` preserves interrupted LangGraph checkpoints for recovery.

### Database, Monitoring & Concurrency
38. **Why SQLite WAL instead of PostgreSQL for Phase 8?** Fits a `7.24 GB` workstation with zero extra daemon overhead; `WAL` + `busy_timeout=5000` + `25` indexes (`13` composite) yielded `0.099 ms` indexed reads and `82.58 wps` (`4.36x` faster writes).
39. **What `O(N^2)` bug did Subphase 7.8 uncover in monitoring?** `CorrelationEngine` serialized unbounded growing lists of every prior event ID on every new correlated event; bounding stored snapshot IDs to the latest `200` while incrementing an integer `event_count` stabilized throughput at `~40 events/s` over `5,000` events with `0` silent drops.
40. **How does `EventQueueManager` handle ingestion bursts without OOM?** Bounded queue depth (`MAX_QUEUE_SIZE=1000`/`5000`) raising explicit `BackpressureError` (`0` silent drops) rather than unbounded memory growth.
41. **How are SQLite backups created safely under WAL concurrency?** `database/backup.py` uses Python's `sqlite3.Connection.backup()` online API + `PRAGMA integrity_check` + SHA-256 verification instead of raw file copies.
42. **Why does `WindowsEventLogCollector` report `unsupported_on_platform` in Linux containers?** Linux containers lack native Windows Event Log APIs (`win32evtlog`/`wevtutil`); failing honestly avoids fabricating `LIVE` events or requiring privileged host mounts.

### Security, RBAC, CSRF & DevSecOps
43. **How is the first Administrator account protected from race conditions?** Atomic thread mutex + SQLite `BEGIN EXCLUSIVE` transaction checks `count_users() == 0` and disables `/api/auth/bootstrap` (`HTTP 409`) immediately after creation.
44. **How are passwords stored?** PBKDF2-HMAC-SHA256 (`200,000` iterations) with unique 16-byte `secrets.token_bytes` salts and constant-time HMAC comparison.
45. **How does prompt-injection sanitization protect agents?** Untrusted log lines and scraped knowledge pass through `sanitize_untrusted_text()`, replacing directive overrides (`Ignore previous instructions...`) with `[FILTERED_DIRECTIVE]`.
46. **How is SSRF prevented in dataset acquisition?** `validate_outbound_url()` blocks non-HTTP(S) schemes (`file://`), loopback/link-local metadata IPs (`169.254.169.254`), and domains outside the official allowlist.
47. **How is ZipSlip prevented during archive extraction?** Inspects archive member paths before extraction and verifies resolved destinations stay strictly inside the target extraction root.
48. **Why does `tests/test_security.py` construct its dummy `AIza...` fixture dynamically?** Prevents false-positive static secret scanner hits (`secret_scan_clean: true`) while testing `redact_secrets()` identically.
49. **How did you handle the 134 Python and 10 npm advisories discovered in Phase 8.2?** Upgraded `pip` (`23.0.1 -> 26.3.1`, removing `14` advisories), separated `devDependencies` (`npm audit --omit=dev`: `0` criticals), confirmed Python 3.10.11 vs Python 3.12 constraints (`Dockerfile` builds on `python:3.12-slim` with patched `filelock`/`pillow`/`soupsieve`/`transformers`), and blocked `public_internet_deployment` cleanly rather than using unsafe `--force` upgrades.
50. **What distinguishes Docker container hardening in `compose.yaml` vs `compose.production.yaml`?** Both run non-root (`UID 10001` backend, `nginx-unprivileged` frontend) with `no-new-privileges:true`; production adds `cap_drop: ALL`, `read_only: true` + `tmpfs` on Nginx, TLS port 443, and `CYBERSENTINEL_AUTH_STRICT=true`.
51. **Why bind Docker Compose to `127.0.0.1:8080` by default?** Prevents unintended LAN/public exposure during local evaluation and demonstration.
52. **Why run `uvicorn --workers 1` in Docker?** Prevents multiple independent SQLite writer contention and stays cleanly inside `7.24 GB` workstation RAM limits alongside ML + ChromaDB memory footprints (`~708 MB` Python RSS under load).
53. **How do GitHub Actions PR CI tests pass without `GEMINI_API_KEY`?** `ci.yml` sets `LLM_PROVIDER=none` and `ENABLE_DETERMINISTIC_FALLBACK=true` with isolated `/tmp` SQLite paths and `workflow` least-privilege `permissions: contents: read`.
54. **Why avoid `pull_request_target` in security workflows?** Prevents untrusted fork PR code from running with write permissions or accessing repository secrets.

### Scenario-Based Troubleshooting Questions
55. **Scenario: Gemini returns HTTP 429 quota exceeded during a live demo.** `ProviderCircuitBreaker` records the rate-limit error, trips `OPEN`, logs status honestly in `System Health`, and completes the investigation cleanly in `deterministic_fallback` mode so analysts still get ML + RAG + Risk + PDF output.
56. **Scenario: An analyst clicks "Approve" on an isolate-host action — what happens next?** Approval status updates to `Approved`, LangGraph checkpoint resumes (`Command(resume="Approved")`), audit log records `analyst_id`, and `executed` remains `False` with a simulation notice.
57. **Scenario: A background worker crashes or gets cancelled during a temp-DB test.** `DurableJobManager` checks cooperative cancellation flags pre-run and at checkpoints, refuses `cancelled -> completed` SQLite transitions, and `wait_for_job()`/`shutdown()` joins threads before cleanup (`ERR-7.9-02`).
58. **Scenario: You need to promote an experimental calibrated ML model safely.** Upload/register artifacts, call `/api/models/{version}/promote` (Administrator + SHA-256 checksum validation), verify LODO/calibration metrics, and roll back via `/api/models/rollback` or `deploy/scripts/rollback.ps1` if regressions appear.
59. **Scenario: Port 8080 / 8012 is busy or Docker Desktop is stopped on a demo laptop.** `start.ps1 -Mode native -Port <free_port>` launches the verified native stack cleanly while documenting Docker status honestly.
60. **Scenario: An interviewer asks what it would take to scale CyberSentinel AI to 500 endpoints.** Move SQLite to PostgreSQL (`Profile C`), switch ChromaDB to client/server or pgvector, introduce Redis/Celery workers, front with OIDC SSO + TLS, and run Python 3.12+ containers behind a managed WAF.
61. **Scenario: How do you prove that `DEMO` or `REPLAY` events aren't confused with real compromises?** Every event carries `is_demo` and `mode_label` (`LIVE`/`REPLAY`/`DEMO`) stored in SQLite, rendered as distinct badges in the React `Log Timeline` and `Active Alerts`, and verified in `verify_phase7.py`.
62. **Scenario: What is your single biggest takeaway from building CyberSentinel AI?** Production-grade security AI depends as much on honest failure boundaries — LODO unseen-attack benchmarks, circuit breakers, human approval gates, and dependency/OS realism — as on accuracy metrics or LLM prompts.
