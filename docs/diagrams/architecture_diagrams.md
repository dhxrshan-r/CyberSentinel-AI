# CyberSentinel AI — 15 Architecture & Workflow Diagrams

Generated against the actual Phase 8 codebase (`app.py`, `agents/`, `ml/`, `rag/`, `monitoring/`, `security/`, `database/`, `core/`, `compose.yaml`, `.github/workflows/`).

## 1. Complete System Architecture
```mermaid
flowchart LR
  User["Security Analyst / Admin"] --> Nginx["Nginx Gateway (127.0.0.1:8080) / Vite UI"]
  Nginx --> FastAPI["FastAPI Backend (app.py :8012)"]
  FastAPI --> Sec["security/ (RBAC, CSRF, Rate Limit, Headers, Audit)"]
  FastAPI --> Mon["monitoring/ (Collectors, EventQueue, Correlation, Alerts)"]
  FastAPI --> Core["core/ (Config, Health, Metrics, DurableJobManager)"]
  FastAPI --> Sup["agents/ (LangGraph Dynamic Supervisor + 8 Agents)"]
  Sup --> Tools["tools/registry.py (15 Typed Defensive Tools)"]
  Sup --> LLM["Gemini 3.5 Flash-Lite / Ollama + ProviderCircuitBreaker"]
  Sup --> RAG["rag/ (ChromaDB + BM25 + Exact ID + RRF + 3-Tier Cache)"]
  FastAPI --> ML["ml/ (XGBoost + Isolation Forest + 5-Layer Unknown Detector)"]
  FastAPI --> DB[("SQLite WAL sentinel.db")]
  RAG --> Chroma[("vector_db/chromadb (3,199 docs)")]
```

## 2. Docker Deployment Architecture
```mermaid
flowchart TB
  Client["Localhost Browser 127.0.0.1:8080"] --> FE["frontend container (nginx-unprivileged:1.27, 256m)"]
  FE -->|"/api/* & SSE proxy_buffering off"| BE["backend container (python:3.12-slim non-root UID 10001, 2560m)"]
  BE --> V1[("database_data:/app/data_store")]
  BE --> V2[("backup_data:/app/backups")]
  BE --> V3[("./vector_db:/app/vector_db")]
  BE --> V4[("./models:/app/models:ro")]
  BE --> V5[("./reports:/app/reports")]
```

## 3. Dynamic LangGraph Supervisor Architecture
```mermaid
flowchart TD
  Start(["Investigation Request"]) --> Classify["Supervisor Objective & Input Classifier"]
  Classify -->|"Auth Incident"| AuthPath["Log Analysis -> Threat Detection -> Investigation -> RAG -> Risk -> Response -> Reporting"]
  Classify -->|"Network Flow Anomaly"| NetPath["Threat Detection -> Investigation -> RAG -> Risk -> Response -> Reporting"]
  Classify -->|"CVE / MITRE Query"| VulnPath["Knowledge Retrieval -> Risk (if asset context) -> Reporting"]
  Classify -->|"Historical Query"| HistPath["Memory Retrieval -> Investigation -> Reporting"]
  Classify -->|"Unsupported Input"| Reject["Input Validation -> Insufficient-Evidence Termination"]
```

## 4. Eight-Agent Orchestration Workflow
```mermaid
flowchart LR
  S["1. Supervisor Agent"] --> L["2. Log Analysis Agent"]
  L --> TD["3. Threat Detection Agent"]
  TD --> INV["4. Investigation Agent"]
  INV --> KR["5. Knowledge Retrieval Agent"]
  KR --> EV{"Evidence Validation"}
  EV -->|"Insufficient & retries < 3"| KR
  EV -->|"Sufficient / Max Retries"| RA["6. Risk Assessment Agent"]
  RA --> RP["7. Response Agent (Simulation-Only)"]
  RP --> AP{"Human Approval Gate"}
  AP --> RPT["8. Reporting Agent (PDF/JSON)"]
```

## 5. ML Training and Inference Pipeline
```mermaid
flowchart LR
  Raw["CSE-CIC-IDS2018 Raw CSV"] --> Val["ml/validation.py"]
  Val --> Dedup["Feature-Vector Deduplication (Leakage Prevention)"]
  Dedup --> Split["Train / Val / Test Splits"]
  Split --> Prep["Median Imputer + StandardScaler (Train-Fit Only)"]
  Prep --> Train["XGBoost / Random Forest / LogReg / Isolation Forest"]
  Train --> Reg["models/registry/registry_manifest.json (SHA-256)"]
  Reg --> Pred["ml/predict.py Runtime Inference"]
```

## 6. Unknown-Threat Detection Pipeline
```mermaid
flowchart TD
  Ev["Incoming Network / System Event"] --> L1["Layer 1: Supervised XGBoost"]
  L1 --> L2["Layer 2: Benign Isolation Forest + MAD + OCSVM"]
  L2 --> L3["Layer 3: Defensive Sigma / Heuristic Rules"]
  L3 --> L4["Layer 4: Temperature Calibration & Entropy OOD Gate"]
  L4 --> Out{"Outcome Label"}
  Out --> K1["known_benign / known_suspicious"]
  Out --> K2["anomalous_unknown / uncertain_prediction"]
  Out --> K3["insufficient_features / unsupported_schema"]
```

## 7. Hybrid RAG Retrieval Pipeline
```mermaid
flowchart LR
  Q["Security Query"] --> Cache{"RAG_CACHE (3-Tier LRU/TTL)"}
  Cache -->|"Hit"| Result["Structured Evidence + Citations"]
  Cache -->|"Miss"| Route{"Exact CVE / MITRE ID?"}
  Route -->|"Yes"| Exact["Exact Metadata Lookup"]
  Route -->|"Natural Language"| Vec["ChromaDB Semantic Search"]
  Route -->|"Keywords"| BM25["BM25 Lexical Search"]
  Exact --> RRF["Reciprocal Rank Fusion (RRF)"]
  Vec --> RRF
  BM25 --> RRF
  RRF --> Rel["rag/relevance.py Sufficiency Filter"]
  Rel --> Result
```

## 8. Real-Time Monitoring Workflow
```mermaid
flowchart LR
  Win["Windows Event Collector (Win10/11 only)"] --> Norm["monitoring/normalizer.py"]
  File["FileLogCollector (Allowlisted)"] --> Norm
  Replay["DatasetReplayController (REPLAY/DEMO)"] --> Norm
  API["Structured JSON/CSV API"] --> Norm
  Norm --> Q["Bounded SQLite EventQueueManager (Backpressure + Retries)"]
  Q --> SSE["/api/events/stream SSE"]
  Q --> Corr["CorrelationEngine -> AlertManager -> Supervisor Auto-Trigger"]
```

## 9. Incident Correlation Workflow
```mermaid
flowchart TD
  Ev["Processed Security Event"] --> Win["Windowed Fingerprint (category + host/ip + time bucket)"]
  Win --> Dedup{"Existing Open Incident?"}
  Dedup -->|"Yes"| Append["Increment event_count & Snapshot Latest 200 Event IDs"]
  Dedup -->|"No"| Create["Create Correlated Incident (Detected)"]
  Append --> Cool{"Cooldown Elapsed & Threshold Met?"}
  Create --> Cool
  Cool -->|"Yes"| Trigger["Enqueue Dynamic LangGraph Investigation"]
```

## 10. Human Approval and Checkpoint Workflow
```mermaid
sequenceDiagram
  participant Graph as LangGraph Orchestrator
  participant DB as SQLite Checkpointer
  participant GW as Approval Gateway
  participant Analyst as Authorized Analyst
  Graph->>DB: Persist state checkpoint (waiting_for_approval)
  Graph->>GW: Create Pending Approval Request (executed=False)
  Analyst->>GW: POST /api/approvals/{id}/decision (Approved/Rejected)
  GW->>DB: Record decision + analyst_id + timestamp
  GW->>Graph: Command(resume=decision)
  Graph->>DB: Complete Reporting Agent (executed=False invariant)
```

## 11. Authentication and Authorization Architecture
```mermaid
flowchart LR
  Req["HTTP Request"] --> TH["TrustedHostMiddleware + Security Headers"]
  TH --> RL["Sliding-Window Rate Limiter"]
  RL --> Auth{"Bearer Token or cs_session Cookie"}
  Auth --> CSRF["Double-Submit X-CSRF-Token Check (Mutations)"]
  CSRF --> RBAC["Role Matrix: Administrator / Security Analyst / Viewer"]
  RBAC --> Audit["security_audit_logs Table"]
```

## 12. Database and Persistent Storage Architecture
```mermaid
flowchart TB
  App["FastAPI Workers"] -->|"WAL + busy_timeout=5000"| SQLite[("sentinel.db (21+ tables, 25 indexes)")]
  App -->|"Embedded Client"| Chroma[("vector_db/chromadb (6 collections, 3,199 docs)")]
  App -->|"SHA-256 Verified Read"| Models[("models/registry/")]
  Backup["database/backup.py sqlite3.backup()"] --> BakFiles[("backups/*.db + chromadb copy")]
```

## 13. CI/CD Pipeline
```mermaid
flowchart LR
  PR["Push / Pull Request"] --> CI["ci.yml (Python 3.12 unittest + Node 22 build/vitest)"]
  PR --> Sec["security.yml (Bandit, pip-audit, Gitleaks, npm audit, SBOM)"]
  PR --> Doc["docker.yml (Compose config, Buildx, Trivy, Smoke Test)"]
  Manual["workflow_dispatch + Manual Env Approval"] --> Rel["release.yml (SBOM & Release Bundle)"]
```

## 14. Failure Recovery Workflow
```mermaid
flowchart TD
  Call["Gemini API Request"] --> CB{"ProviderCircuitBreaker"}
  CB -->|"CLOSED"| API["Invoke gemini-3.5-flash-lite"]
  API -->|"Success"| Done["Return llm_agentic Output"]
  API -->|"Quota / Timeout Error"| Trip["Record Failure -> Open Breaker"]
  Trip --> FB["Switch to deterministic_fallback (0 LLM Calls)"]
  CB -->|"OPEN"| FB
  CB -->|"HALF_OPEN (Single-Flight Probe)"| API
```

## 15. End-to-End Incident Lifecycle
```mermaid
flowchart LR
  I["1. Ingestion (LIVE/REPLAY/DEMO)"] --> D["2. Layered ML + Rule Detection"]
  D --> C["3. Correlation & Alert"]
  C --> Inv["4. Dynamic Supervisor Investigation"]
  Inv --> Rag["5. Hybrid RAG Evidence & Citations"]
  Rag --> Risk["6. Explainable Risk Assessment"]
  Risk --> Apr["7. Human Approval (executed=False)"]
  Apr --> Rpt["8. PDF Incident Report & Audit Log"]
```
