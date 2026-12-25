# CyberSentinel AI — Autonomous Cybersecurity Threat Detection & Response System

**Release**: `v1.0.0-rc.1` · **License**: [MIT](LICENSE) · **Author**: Dharshan R.

**CyberSentinel AI** is a local-first defensive cybersecurity investigation, Agentic RAG threat-intelligence, and Enterprise SIEM platform built with **FastAPI**, **LangGraph**, **Hybrid RAG (`ChromaDB` + `BM25` + Exact-ID + `RRF`)**, **XGBoost / Isolation Forest ML**, **SQLite (`WAL`)**, and a **React + TypeScript** charcoal SIEM frontend.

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
See [docs/architecture.md](docs/architecture.md) for the full Mermaid architecture diagram, component boundaries, trust boundaries, and container topology.

## 4. Technology Stack
- **Backend**: Python `3.12-slim` (Docker) / `3.10.11` (native Windows), FastAPI, Uvicorn, LangGraph `1.0.1`, LangChain `0.3.30`, ReportLab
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

## 6. RAG Knowledge Retrieval Architecture
`3,199` indexed ChromaDB documents across `6` collections:
- `mitre_attack`: `750`
- `vulnerability_intelligence`: `303`
- `cisa_kev`: `1,850`
- `security_policies`: `94`
- `detection_rules`: `200`
- `historical_incidents`: `2`

Queries execute semantic search + BM25 + exact `CVE`/`MITRE` ID lookup fused with Reciprocal Rank Fusion (`RRF`), relevance filtering, and strict citation validation.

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
```powershell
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
- `GEMINI_API_KEY`: Optional Gemini API key (keep secret).
- `CYBER_DB`: SQLite path (`/app/data_store/sentinel.db` in Docker; `sentinel.db` native).
- `AUTH_STRICT`, `CSRF_STRICT`, `COOKIE_SECURE`, `TRUSTED_HOSTS`, `CORS_ALLOWED_ORIGINS`: Harden for private single-host TLS deployments.
- `DOCKER_BASE_URL`, `DOCKER_ADMIN_USER`, `DOCKER_ADMIN_PASS`, `DOCKER_VIEWER_USER`, `DOCKER_VIEWER_PASS`: **Required** environment variables for running `scripts/verify_docker_live.py` (no hardcoded default passwords).

## 12. Local Native Development Instructions
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe deploy\scripts\init_artifacts.py
.\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8012
```
In a second terminal:
```powershell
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

## 14. Security Measures & Scans (`v1.0.0-rc.1`)
- See [docs/SECURITY.md](docs/SECURITY.md) and [reports/phase8/security_closure_report.md](reports/phase8/security_closure_report.md).
- **Trivy `0.77.0`**: Frontend **`0`** OS vulns (`Alpine 3.24.2`); Backend OS **`0` Critical / `0` fixable** (`Debian 13.8`).
- **Docker Scout `1.28.0` Frontend**: Reduced from `18C/69H/82M/25L` (`D 33%`) to `0C/4H/2M/1L/15?` (`C 56%`).
- **SBOMs**: `reports/phase8/sbom_backend_cyclonedx.json` (`308` components) & `reports/phase8/sbom_frontend_spdx.json` (`101` packages).
- **Local Secret Scan**: `507` files scanned, `0` real secret hits.

## 15. Known Limitations
- **Unseen Attack Generalization**: Leave-One-Capture-Day-Out `DoS` recall is `1.30%` (`AUC 0.02599`); **do not rely on this system as a zero-day detector.**
- **Public Internet Deployment (`BLOCKED`)**: Single-writer SQLite, unfixed upstream advisories (`chromadb==1.5.9`, `orjson==3.13.0`, `pillow==13.0.0`), breaking major-version advisories (`langchain`/`langgraph`/`react-router-dom` v7), and simulation-only scope.
- **External Datasets**: `CICIDS2017` requires manual UNB registration; `UNSW-NB15` returned HTTP `503`. Raw/processed datasets are excluded from Git via `.gitignore`.
- **Windows Event Log in Containers**: Disabled gracefully inside Linux Docker containers (`collector_capabilities.windows_event_log: false`).

## 16. Screenshots (Verified Docker & Native Edge CDP — `0` Console Errors)

| SIEM Dashboard (`1440x900`) | Login Screen |
|---|---|
| ![SIEM Dashboard](reports/screenshots/phase8/docker/dashboard_1440x900.png) | ![Login](reports/screenshots/phase8/docker/login.png) |

| Agent Operations (`React Flow`) | Intelligence & Model Governance |
|---|---|
| ![Agent Operations](reports/screenshots/phase8/docker/agent_operations.png) | ![Intelligence](reports/screenshots/phase8/docker/intelligence_generalization.png) |

## 17. Future Enhancements
- PostgreSQL + Redis migration path for multi-node production deployments.
- Coordinated major-version upgrades for `langchain`/`langgraph` (`1.x` / `checkpoint 4.x`) and `react-router-dom` (`7.x`).
- External upstream patch adoption for `chromadb`, `orjson`, and `pillow` once published.
- Expanded multi-day network-flow training datasets for stronger out-of-distribution generalization.

## 18. License & Acknowledgements
Licensed under the **MIT License** — see [LICENSE](LICENSE). Built using open defensive security resources including MITRE ATT&CK, NVD CVE, CISA KEV, OWASP Top 10, NIST CSF, SigmaHQ rules, CSE-CIC-IDS2018, and LogHub (all subject to their respective upstream terms; raw datasets are not redistributed in this repository).
