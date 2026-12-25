# CyberSentinel AI — Docker Deployment Guide

## 1. Architecture Overview
- **`backend`** (`Dockerfile`, `python:3.12-slim`, UID `10001` non-root `cybersentinel`, `--workers 1`, bounded `OMP_NUM_THREADS=2`, `mem_limit: 2560m`): Runs FastAPI, LangGraph agents, XGBoost/IsolationForest ML inference, ChromaDB + BM25 Hybrid RAG, and SQLite (`WAL`).
- **`frontend`** (`frontend/Dockerfile`, `node:22-alpine` -> `nginxinc/nginx-unprivileged:1.27-alpine`, `mem_limit: 256m`): Serves the built Vite React SIEM bundle and proxies `/api/`, `/healthz`, `/readyz`, `/reports/eda/`, and SSE streams (`/api/events/stream`, `/api/investigations/*/stream`) with `proxy_buffering off`.
- **Gateway Binding**: `127.0.0.1:8080` by default in `compose.yaml` (backend port `8012` is exposed only on the private Compose network).

## 2. Platform Collector Behavior in Containers
- Native Windows Event Log collection (`WindowsEventLogCollector`) automatically sets status to `unsupported_on_platform` inside Linux containers without fabricating Windows events or requesting host filesystem root mounts.
- Linux-compatible application log collectors, JSON/CSV ingestion, and controlled `REPLAY`/`DEMO` dataset streams operate normally inside containers.

## 3. Quick Commands (Workstation with Docker Desktop Running)
```powershell
# Validate merged Compose config
docker compose config

# Build backend and frontend sequentially (recommended on <=8 GB RAM hosts)
docker compose build backend
docker compose build frontend

# Start services (local demonstration profile bound to 127.0.0.1:8080)
docker compose up -d
docker compose ps
docker compose logs --tail=100
```
Stop without removing persistent database or backup volumes:
```powershell
docker compose down
```
> **WARNING**: Never run `docker compose down -v` on valuable databases or backups.

## 4. Artifact Initialization (`deploy/scripts/init_artifacts.py`)
On container start, `init_artifacts.py`:
1. Validates SHA-256 checksums in `models/registry/registry_manifest.json`.
2. Checks `vector_db/chromadb/chroma.sqlite3` without rebuilding `3,199` embeddings on restart.
3. Runs idempotent SQLite migrations while preserving existing incidents, users, and checkpoints.
