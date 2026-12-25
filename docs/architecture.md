# CyberSentinel AI — System Architecture

This document describes the verified runtime architecture of **CyberSentinel AI (`v1.0.0-rc.1`)**, covering the React SIEM frontend, FastAPI backend, SQLite WAL storage, ML inference, Hybrid RAG, SIEM event monitoring, authentication/RBAC, and Docker Compose deployment.

## 1. High-Level Architecture Diagram

```mermaid
flowchart TB
    Browser["Analyst Browser<br/>(React 18 + TypeScript + Vite)"]
    Nginx["Nginx Unprivileged Reverse Proxy<br/>(127.0.0.1:8080, Alpine 3.24.2, USER 101)"]
    API["FastAPI Backend<br/>(Python 3.12-slim, Uvicorn :8012, USER cybersentinel)"]

    subgraph Core["Application & Security Layer"]
        Auth["PBKDF2-HMAC-SHA256 Auth<br/>RBAC + CSRF + Rate Limit"]
        Sup["LangGraph Dynamic Supervisor<br/>(8 Agents, 15 Typed Tools)"]
        CB["Provider Circuit Breaker<br/>(Gemini / Ollama -> Deterministic Fallback)"]
        Mon["SIEM Monitoring & Replay Queue<br/>(Event Normalizer + Correlation)"]
    end

    subgraph Intel["ML & Knowledge Engines"]
        ML["XGBoost Classifier + 5-Layer<br/>Unknown-Threat Detection"]
        Reg["Model Registry<br/>(SHA-256 Checksum Verified)"]
        RAG["Hybrid RAG Engine<br/>(Dense + BM25 + Exact-ID + RRF)"]
    end

    subgraph Data["Persistent Storage (Docker Volumes / Host Bind)"]
        SQLite["SQLite WAL<br/>(/app/data_store/sentinel.db)"]
        Chroma["ChromaDB Vector Store<br/>(3,199 docs / 6 collections)"]
        Models["Model Artifacts<br/>(/app/models:ro)"]
    end

    Browser -->|"HTTP / SSE / X-CSRF-Token"| Nginx
    Nginx -->|"proxy_pass (SSE buffering off)"| API
    API --> Auth
    Auth --> Sup
    Auth --> Mon
    Sup --> CB
    Sup --> ML
    Sup --> RAG
    Mon --> ML
    Mon --> Sup
    ML --> Reg
    Reg --> Models
    RAG --> Chroma
    Sup --> SQLite
    Mon --> SQLite
    Auth --> SQLite
```

## 2. Frontend Architecture
- **Stack**: React `18.3.1`, TypeScript `5.6.3`, Vite `5.4.21`, Tailwind CSS, Recharts, `@xyflow/react`, Lucide React.
- **Design**: Charcoal horizontal top-navigation Enterprise SIEM layout (`#20232B` / `#171A21`) with code-split lazy routes (`43.60 kB` entry JS bundle, gzip `12.66 kB`).
- **Views**: Dashboard, Logs & Events, Threats, AI Agents (interactive React Flow graph), Intelligence & Model Governance, Reports (PDF export), and Settings / System Health.
- **Realtime**: Server-Sent Events (SSE) streamed through Nginx with automatic polling fallback and explicit `LIVE` / `REPLAY` / `DEMO` provenance badges.
- **Routing & Security**: Client-side `BrowserRouter` SPA (`react-router-dom 6.28.0`), no SSR loaders or server actions, automatic `401` session expiration handling, and double-submit `X-CSRF-Token` mutation headers.

## 3. Backend Architecture
- **Framework**: FastAPI (`app.py`) running on Uvicorn inside `python:3.12-slim` (Docker) or Python `3.10.11` (native Windows).
- **Dynamic Supervisor (`agents/supervisor.py`, `agents/orchestrator.py`)**: Conditional LangGraph routing across eight specialized defensive agents (`Supervisor`, `Log Analysis`, `Threat Detection`, `Investigation`, `Knowledge Retrieval`, `Risk Assessment`, `Response`, `Reporting`) with bounded retries, SQLite checkpoint persistence (`agents/checkpointer.py`), and human approval interrupts (`agents/approvals.py`).
- **Tool Registry (`tools/registry.py`)**: `15` registered defensive tools with validated schemas and role/permission enforcement.
- **Resilience (`agents/llm_provider.py`, `agents/provider_resilience.py`)**: `ProviderCircuitBreaker` protects calls to Gemini (`gemini-3.5-flash-lite`) or Ollama and fails over transparently to `deterministic_fallback` on quota/network/parse errors.
- **Simulation-Only Invariant**: Defensive response actions strictly preserve `executed=False`; no automated OS/firewall/account modifications occur.

## 4. Database Architecture
- **Engine**: Embedded SQLite in **WAL mode** (`busy_timeout=5000`) with composite indexes (`25+` indexes) and online backups via `sqlite3.Connection.backup()`.
- **Separate Environments**:
  - Docker persistent volume `cybersentinel-ai_database_data`: `/app/data_store/sentinel.db`
  - Native Windows workspace: `sentinel.db`
- **Stored Entities**: Users/sessions, failed login tracking, investigations, LangGraph checkpoints, human approval queues, alerts, security audit logs, and durable background jobs (`core/job_manager.py`).

## 5. ML Inference Workflow
- **Active Supervised Model**: `cicids2018-xgboost-v2.0-202612171641` (`7/7` SHA-256 checksums verified in `models/registry/`).
- **Layered Unknown-Threat Detection**: Combines supervised XGBoost classification, benign-reference Isolation Forest / anomaly scoring, defensive Sigma-style rule matching, out-of-distribution checks, and explicit prediction uncertainty reporting.
- **Honest Generalization**: Unseen DoS capture-day anomaly recall remains limited (`1.30%`, `AUC 0.02599`); the system is positioned for triage and assisted investigation, not zero-day detection guarantees.

## 6. RAG Knowledge Retrieval Pipeline
- **Knowledge Base**: `3,199` indexed ChromaDB documents across `6` collections:
  - `mitre_attack`: `750`
  - `vulnerability_intelligence`: `303`
  - `cisa_kev`: `1,850`
  - `security_policies`: `94`
  - `detection_rules`: `200`
  - `historical_incidents`: `2`
- **Hybrid Retrieval (`rag/`)**: Dense vector search (`sentence-transformers/all-MiniLM-L6-v2`) + `BM25` keyword scoring + exact `CVE`/`MITRE` identifier lookup + Reciprocal Rank Fusion (`RRF`) + evidence sufficiency filtering + 3-tier LRU/TTL cache.

## 7. SIEM Event Processing
- **Authorized Sources**: API JSON/CSV ingestion, local file log monitoring, controlled dataset replay (`demo_csv`, `loghub`, `cicids2018`), and native Windows Event Log collector (on Windows hosts; gracefully reported unavailable inside Linux containers).
- **Pipeline**: Bounded processing queue -> unified Pydantic schema normalization -> deduplication -> layered detection -> incident correlation -> optional automatic LangGraph investigation -> persistent alerts & SSE broadcast.

## 8. Authentication & Authorization
- **Password Hashing**: `PBKDF2-HMAC-SHA256` (`200,000` iterations, random 16-byte salt).
- **Session & CSRF**: Server-side revocable sessions with TTL, account lockout (`5` failures -> `300s`), double-submit `X-CSRF-Token` validation, and sliding-window rate limiting (`429`).
- **RBAC Roles**: `Administrator`, `Security Analyst`, and `Viewer` enforced per API route.
- **Recovery CLI**: `deploy/scripts/recover_admin.py` provides TTY-only interactive password recovery (revokes sessions, clears lockout, logs audit event) without hardcoding credentials or exposing public reset endpoints.

## 9. Docker Deployment Architecture
- **Backend Container (`cybersentinel-backend`)**: `cybersentinel-ai-backend:v1.0.0-rc.1`, pinned to `python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14`, non-root `USER cybersentinel`, `privileged=false`, `no-new-privileges:true`, internal port `8012/tcp` only (no host exposure).
- **Frontend Container (`cybersentinel-frontend`)**: `cybersentinel-ai-frontend:v1.0.0-rc.1`, pinned builder `node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400` and pinned runtime `nginxinc/nginx-unprivileged:alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e` (`nginx/1.31.7`, Alpine `3.24.2`), non-root `USER 101`, bound exclusively to `127.0.0.1:8080`.
- **Health Checks**: `/nginx-health`, `/healthz`, and `/readyz` (validating SQLite DB + ML model readiness).
