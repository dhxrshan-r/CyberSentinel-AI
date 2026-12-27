<div align="center">

# CyberSentinel AI

**Autonomous Cybersecurity Threat Detection, Hybrid RAG Intelligence & Enterprise SIEM Platform**

[![Release](https://img.shields.io/badge/release-v1.0.0-1f6feb?style=flat-square)](https://github.com/dhxrshan-r/CyberSentinel-AI/releases/tag/v1.0.0)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea043?style=flat-square)](LICENSE)
[![CI Verification](https://github.com/dhxrshan-r/CyberSentinel-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/dhxrshan-r/CyberSentinel-AI/actions/workflows/ci.yml)
[![DevSecOps](https://github.com/dhxrshan-r/CyberSentinel-AI/actions/workflows/security.yml/badge.svg)](https://github.com/dhxrshan-r/CyberSentinel-AI/actions/workflows/security.yml)
[![Docker Build & Smoke](https://github.com/dhxrshan-r/CyberSentinel-AI/actions/workflows/docker.yml/badge.svg)](https://github.com/dhxrshan-r/CyberSentinel-AI/actions/workflows/docker.yml)

*Local-first defensive SOC platform built with FastAPI, LangGraph (8-Agent Supervisor), Hybrid RAG (ChromaDB + BM25 + RRF), XGBoost / Isolation Forest ML, SQLite (WAL), and React + TypeScript.*

<br/>

<img src="docs/images/dashboard.png" alt="CyberSentinel AI Enterprise SIEM Dashboard" width="920"/>

</div>

> **Responsible Use Notice**: CyberSentinel AI is a defensive research, triage, and demonstration platform intended for authorized localhost or private single-host environments. All defensive response recommendations strictly enforce **`executed=False`** (simulation-only) and require human approval; no automated firewall blocks, account lockouts, or offensive actions are executed.

---

## 1. Real-World Cybersecurity Problem Statement
Security Operations teams face alert fatigue, fragmented threat intelligence across MITRE ATT&CK / NVD / CISA KEV feeds, slow manual incident correlation, and LLM wrappers that hallucinate citations or conceal ML generalization limits. CyberSentinel AI combines layered ML detection, evidence-grounded Hybrid RAG, dynamic multi-agent orchestration with deterministic fallback, and a human-in-the-loop approval gateway inside a compact enterprise SIEM interface.

## 2. Main Features
- **Enterprise SIEM Dashboard** (`React 18` + `TypeScript` + `Vite`): Charcoal top-navigation layout (`#20232B` / `#171A21`), severity cards, compact alert tables, Recharts trend/donut charts, `LIVE`/`REPLAY`/`DEMO` provenance badges, and SSE streaming with polling fallback.
- **Layered Threat Detection**: Supervised XGBoost classifier (`cicids2018-xgboost-v2.0-202612171641`) paired with benign-reference Isolation Forest anomaly detection, Sigma-style defensive rules, OOD assessment, and uncertainty reporting.
- **Hybrid Agentic RAG**: `3,199` indexed ChromaDB documents across `6` collections combining dense vectors, BM25, exact `CVE`/`MITRE` ID lookup, RRF fusion, and evidence sufficiency filtering.
- **Dynamic 8-Agent LangGraph Supervisor**: Conditional routing across `Supervisor`, `Log Analysis`, `Threat Detection`, `Investigation`, `Knowledge Retrieval`, `Risk Assessment`, `Response`, and `Reporting` with `15` typed defensive tools, persistent SQLite checkpoints, and circuit-breaker failover (`Gemini` / `Ollama` -> `deterministic_fallback`).
- **Human-in-the-Loop Approvals & PDF Reports**: Simulation-only (`executed=False`) response approval workflow and ReportLab PDF incident exports.
- **Hardened Auth & RBAC**: PBKDF2-HMAC-SHA256 hashing, single-use `/api/auth/bootstrap`, account lockout, CSRF double-submit protection, rate limiting, security audit logs, and TTY-only admin recovery CLI (`deploy/scripts/recover_admin.py`).

## 3. System Architecture
```mermaid
flowchart LR
  User["Security Analyst / Admin"] --> Nginx["Nginx Gateway (127.0.0.1:8080) / Vite UI"]
  Nginx --> FastAPI["FastAPI Backend (app.py :8012)"]
  FastAPI --> Sec["security/ (RBAC, CSRF, Rate Limit, Audit)"]
  FastAPI --> Mon["monitoring/ (Collectors, EventQueue, Correlation)"]
  FastAPI --> Core["core/ (Config, Health, DurableJobManager)"]
  FastAPI --> Sup["agents/ (LangGraph Supervisor + 8 Agents)"]
  Sup --> Tools["tools/registry.py (15 Typed Defensive Tools)"]
  Sup --> LLM["Gemini / Ollama + ProviderCircuitBreaker"]
  Sup --> RAG["rag/ (ChromaDB + BM25 + Exact ID + RRF + Cache)"]
  FastAPI --> ML["ml/ (XGBoost + Isolation Forest + 5-Layer Detector)"]
  FastAPI --> DB[("SQLite WAL sentinel.db")]
  RAG --> Chroma[("vector_db/chromadb")]
```

See [docs/architecture.md](docs/architecture.md) and [docs/diagrams/architecture_diagrams.md](docs/diagrams/architecture_diagrams.md) for the full 15-diagram reference, component boundaries, and trust boundaries.

## 4. Technology Stack
- **Backend**: Python `3.12-slim` (Docker/CI) / `3.10+` (native), FastAPI (`>=0.115,<1`), Uvicorn (`>=0.30,<1`), LangGraph (`>=1.2.25,<2`), LangChain (`>=1.4.10,<2`), ReportLab (`>=4,<5`)
- **ML**: XGBoost, Scikit-Learn, Pandas, PyArrow, Joblib (versioned registry with SHA-256 checksums)
- **RAG**: ChromaDB `1.5.9`, `sentence-transformers/all-MiniLM-L6-v2`, `rank-bm25`, 3-tier LRU/TTL cache
- **Storage**: SQLite (`WAL` mode, composite indexes, online `sqlite3.backup()`)
- **Frontend**: React `18.3.1`, TypeScript `5.6.3`, Vite `5.4.21` (`43.60 kB` entry JS), Tailwind CSS, Recharts, `@xyflow/react`, Lucide React
- **Containers**: Pinned multi-stage Docker images + unprivileged `nginx/1.31.7` Alpine (`3.24.2`) reverse proxy

## 5. AI/ML Architecture & Model Registry
- **Active Model**: `cicids2018-xgboost-v2.0-202612171641` (`7/7` SHA-256 checksums verified under `models/registry/`).
- **Historical Held-Out Metrics**: `99.90%` accuracy, `0.99872` weighted F1 on familiar CICIDS2018 classes.
- **5-Layer Unknown-Threat Pipeline**: Supervised XGBoost + benign-reference Isolation Forest + rule-based matching + OOD checks + uncertainty reporting.
- **Registry Governance**: Admin-only promotion/rollback APIs with checksum validation and rollback preservation.

```mermaid
flowchart LR
  Raw["CSE-CIC-IDS2018 Dataset"] --> Val["ml/validation.py"]
  Val --> Dedup["Feature-Vector Deduplication"]
  Dedup --> Split["Stratified Train / Val / Test Splits"]
  Split --> Prep["Median Imputer + StandardScaler (Train-Fit)"]
  Prep --> Train["XGBoost + Benign Isolation Forest"]
  Train --> Reg["models/registry/registry_manifest.json (SHA-256)"]
  Reg --> Pred["ml/predict.py (5-Layer Unknown-Threat Pipeline)"]
```

## 6. RAG Knowledge Retrieval Architecture
`3,199` indexed ChromaDB documents across `6` collections:
- `mitre_attack`: `750`
- `vulnerability_intelligence`: `303`
- `cisa_kev`: `1,850`
- `security_policies`: `94`
- `detection_rules`: `200`
- `historical_incidents`: `2`

Queries execute semantic search + BM25 + exact `CVE`/`MITRE` ID lookup fused with Reciprocal Rank Fusion (`RRF`), relevance filtering, and strict citation validation.

```mermaid
flowchart LR
  Q["Security Query"] --> Cache{"3-Tier LRU/TTL Cache"}
  Cache -->|"Hit"| Result["Structured Evidence + Citations"]
  Cache -->|"Miss"| Route{"Query Routing"}
  Route -->|"CVE / MITRE ID"| Exact["Exact Metadata Lookup"]
  Route -->|"Semantic"| Vec["ChromaDB Vector Search"]
  Route -->|"Lexical"| BM25["BM25 Search"]
  Exact --> RRF["Reciprocal Rank Fusion (RRF)"]
  Vec --> RRF
  BM25 --> RRF
  RRF --> Rel["rag/relevance.py Sufficiency Filter"]
  Rel --> Result
```

## 7. SIEM Monitoring Workflow
Authorized ingestion sources (API JSON/CSV, local file logs, controlled dataset replay, and native Windows Event Logs on Windows hosts) flow through:
`Ingestion -> Pydantic Normalization -> Deduplication -> Layered Detection -> Correlation -> Supervisor Investigation -> Risk Assessment -> Human Approval (executed=False) -> PDF Report`.

## 8. RBAC & Authentication
- Roles: **`Administrator`**, **`Security Analyst`**, **`Viewer`**.
- `PBKDF2-HMAC-SHA256` (`200,000` iterations, random 16-byte salt), failed login lockout (`5` -> `300s`), double-submit `X-CSRF-Token`, revocable sessions, and audit logs.
- Interactive container admin recovery:
  ```powershell
  docker exec -it cybersentinel-backend python deploy/scripts/recover_admin.py
  ```

## 9. Installation Prerequisites
- **Docker path**: Docker Desktop with Linux Engine (`>= 4–8 GB` RAM recommended; tested on `7.24 GB` usable RAM host).
- **Native path**: Python `3.10+`, Node.js `20+`, npm `10+`.
- **Optional LLM**: `GEMINI_API_KEY` (Google AI Studio) or local Ollama; system automatically uses `deterministic_fallback` when unavailable.

## 10. Docker Setup & Deployment (`http://127.0.0.1:8080`)
```mermaid
flowchart TB
  Client["Browser 127.0.0.1:8080"] --> FE["frontend (nginx-unprivileged:alpine, 256m)"]
  FE -->|"/api/* & SSE proxy_buffering off"| BE["backend (python:3.12-slim UID 10001, 2560m)"]
  BE --> V1[("database_data:/app/data_store")]
  BE --> V2[("backup_data:/app/backups")]
  BE --> V3[("./vector_db:/app/vector_db")]
  BE --> V4[("./models:/app/models:ro")]
  BE --> V5[("./reports:/app/reports")]
```

On a fresh Linux/macOS clone, pre-create the bind-mounted directories referenced in `compose.yaml` so Docker does not create them as `root` (the backend container runs as UID/GID `10001`):
```bash
cp .env.example .env
mkdir -p vector_db/chromadb reports models/registry data/metadata data/processed
chown -R 10001:10001 vector_db reports   # Linux hosts (or sudo chown -R 10001:10001 ...)
docker compose config -q
docker compose build backend
docker compose build frontend
docker compose up -d
docker compose ps
```
Verify health endpoints:
- Frontend / Nginx: `http://127.0.0.1:8080/nginx-health`
- Backend Liveness: `http://127.0.0.1:8080/healthz`
- Backend Readiness: `http://127.0.0.1:8080/readyz`

Both Dockerfiles pin verified multi-arch base-image digests (`python:3.12-slim`, `node:22-alpine`, `nginxinc/nginx-unprivileged:alpine`).

## 11. Environment Variable Configuration
Copy `.env.example` to `.env` (never commit `.env`). Key variables:
- `LLM_PROVIDER`: `gemini`, `ollama`, or `none` (set `LLM_PROVIDER=none` with `ENABLE_DETERMINISTIC_FALLBACK=true` for offline/deterministic startup without an API key).
- `GEMINI_API_KEY`: Optional Gemini API key (keep secret).
- `CYBER_DB`: SQLite path (`/app/data_store/sentinel.db` in Docker; `./sentinel.db` native).
- `CHROMA_PERSIST_DIRECTORY`: ChromaDB directory (`/app/vector_db/chromadb` in Docker; `./vector_db/chromadb` native).
- `CYBERSENTINEL_AUTH_STRICT`, `CYBERSENTINEL_CSRF_STRICT`, `COOKIE_SECURE`, `TRUSTED_HOSTS`, `CORS_ALLOWED_ORIGINS`: Harden for private single-host TLS deployments (see [docs/configuration.md](docs/configuration.md) and [docs/secrets_management.md](docs/secrets_management.md)).
- `DOCKER_BASE_URL`, `DOCKER_ADMIN_USER`, `DOCKER_ADMIN_PASS`, `DOCKER_VIEWER_USER`, `DOCKER_VIEWER_PASS`: **Required** environment variables for running `scripts/verify_docker_live.py` (no hardcoded default passwords).

## 12. Fresh-Clone Native Installation & Provisioning
Private local databases (`sentinel.db`), trained ML models (`models/`), and ChromaDB indexes (`vector_db/`) are excluded from the public Git repository via `.gitignore`.

### Fresh Installation (Windows PowerShell / Linux & macOS)
1. **Create and activate a Python virtual environment, then install CPU-only PyTorch and dependencies:**
   ```powershell
   # Windows PowerShell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install --index-url https://download.pytorch.org/whl/cpu torch
   python -m pip install -r requirements.txt
   ```
   ```bash
   # Linux / macOS
   python3 -m venv .venv
   source .venv/bin/activate
   python -m pip install --index-url https://download.pytorch.org/whl/cpu torch
   python -m pip install -r requirements.txt
   ```
2. **Configure environment and initialize SQLite schema + optional demo fixture:**
   ```bash
   cp .env.example .env
   python deploy/scripts/init_artifacts.py --demo-fixture
   ```
3. **Provision the initial Administrator account** (choose one):
   - Interactive CLI: `python deploy/scripts/recover_admin.py`
   - Or after starting the API, single-use `POST /api/auth/bootstrap` (see [docs/api_reference.md](docs/api_reference.md) and [docs/openapi.json](docs/openapi.json)).
4. **Initialize baseline ChromaDB knowledge base** (indexes `data/knowledge.json` + built-in incident seeds; run `python scripts/sync_knowledge.py` per [DATASET_INTEGRATION_MANUAL.md](DATASET_INTEGRATION_MANUAL.md) for full external feeds):
   ```bash
   python scripts/build_knowledge_base.py
   ```
5. **Optional — Train sample ML models** (requires downloading and preprocessing datasets first; without trained models, `/healthz` and `/readyz` still pass with `ml_models: "unavailable"` and rule-based detection fallback):
   ```bash
   python scripts/download_datasets.py
   python scripts/preprocess_datasets.py
   python -m ml.train_model --profile sample
   ```
   *(Existing local deployments with pre-trained `models/`, `sentinel.db`, and `vector_db/` should restore their own backups rather than retraining.)*
6. **Start the backend and frontend:**
   ```bash
   python -m uvicorn app:app --host 127.0.0.1 --port 8012
   ```
   In a second terminal:
   ```bash
   cd frontend
   npm ci
   npm run dev   # http://127.0.0.1:5173 proxying /api -> 127.0.0.1:8012
   ```

## 13. Testing Instructions
```powershell
# Backend (69 unit/integration/security/recovery/deployment tests)
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe scripts/verify_recovery.py
.\.venv\Scripts\python.exe scripts/verify_backup_restore.py
.\.venv\Scripts\python.exe scripts/verify_phase8.py

# Frontend (26 Vitest tests + typecheck + lint + build)
cd frontend
npm run typecheck
npm run lint
npm run test
npm run build
cd ..

# Live Docker E2E (set credentials explicitly in env)
$env:DOCKER_ADMIN_USER="<admin>"
$env:DOCKER_ADMIN_PASS="<password>"
$env:DOCKER_VIEWER_USER="<viewer>"
$env:DOCKER_VIEWER_PASS="<password>"
.\.venv\Scripts\python.exe scripts/verify_docker_live.py
```

## 14. Security Measures & Scans (`v1.0.0`)
- See [docs/SECURITY.md](docs/SECURITY.md), [docs/security_architecture.md](docs/security_architecture.md), and [docs/security_limitations.md](docs/security_limitations.md).
- **Automated CI/CD Security Gates** (GitHub Actions on `v1.0.0`): Bandit (HIGH/HIGH), `pip-audit`, Gitleaks secret scanning, `npm audit --omit=dev --audit-level=critical`, CycloneDX SBOM generation, and Trivy (`HIGH,CRITICAL`) scans on both backend and frontend container images.
- **API & Architecture Docs:** [docs/api_reference.md](docs/api_reference.md) and [docs/openapi.json](docs/openapi.json).

## 15. Known Limitations
- **Unseen Attack Generalization**: Leave-One-Capture-Day-Out `DoS` recall is `1.30%` (`AUC 0.02599`); **do not rely on this system as a zero-day detector.**
- **Public Internet Deployment (`BLOCKED`)**: Single-writer SQLite, unfixed upstream advisories (`chromadb==1.5.9`, `orjson==3.13.0`, `pillow==13.0.0`), breaking major-version advisories (`langchain`/`langgraph`/`react-router-dom` v7), and simulation-only scope.
- **External Datasets**: `CICIDS2017` requires manual UNB registration; `UNSW-NB15` returned HTTP `503`. Raw/processed datasets are excluded from Git via `.gitignore`.
- **Windows Event Log in Containers**: Disabled gracefully inside Linux Docker containers (`collector_capabilities.windows_event_log: false`).

## 16. Application Screenshots
All screenshots below were captured from the live containerized CyberSentinel AI SIEM (`127.0.0.1:8080`) using sanitized demonstration/replay telemetry (`192.0.2.x` / `198.51.100.x` / `203.0.113.x`).

<div align="center">

| Main Security Dashboard (`1920x1080`) | Threat Detection & ML Analytics (`1440x900`) |
|---|---|
| <img src="docs/images/dashboard.png" alt="SIEM Dashboard" width="440"/> | <img src="docs/images/threat-detection.png" alt="Threat Detection and ML Analytics" width="440"/> |

| 8-Agent Incident Investigation (`1440x900`) | Hybrid RAG Intelligence (`1440x900`) |
|---|---|
| <img src="docs/images/investigation.png" alt="Agent Operations Workflow" width="440"/> | <img src="docs/images/ai-assistant.png" alt="Hybrid RAG Knowledge Intelligence" width="440"/> |

| Model Generalization & Monitoring (`1440x900`) |
|---|
| <img src="docs/images/model-monitoring.png" alt="Model Generalization and Monitoring" width="520"/> |

</div>

## 17. Future Enhancements
- PostgreSQL + Redis migration path for multi-node production deployments.
- Coordinated major-version upgrades for `langchain`/`langgraph` (`1.x` / `checkpoint 4.x`) and `react-router-dom` (`7.x`).
- External upstream patch adoption for `chromadb`, `orjson`, and `pillow` once published.
- Expanded multi-day network-flow training datasets for stronger out-of-distribution generalization.

## 18. License & Acknowledgements
CyberSentinel AI source code is licensed under the **MIT License** — see [LICENSE](LICENSE). Built using open defensive security resources including MITRE ATT&CK, NVD CVE, CISA KEV, OWASP Top 10, NIST CSF, SigmaHQ rules, CSE-CIC-IDS2018, and LogHub; raw datasets are not redistributed in this repository, and `data/knowledge.json` contains three local demo policy entries referencing MITRE ATT&CK (`T1110`), CISA, and NIST CSF. All upstream resources remain subject to their respective licenses and terms of use — see [docs/license_and_attribution.md](docs/license_and_attribution.md).
