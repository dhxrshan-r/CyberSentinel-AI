# CyberSentinel AI — Installation Guide

## Prerequisites
- **Native Windows**: Python `3.10+` (`3.10.11` verified), Node.js `>=18` (`v26.15.1` verified), >= 2 GB free disk space (`>= 15 GB` for full raw dataset profile), 8 GB system RAM recommended.
- **Containerized (Docker)**: Docker Engine + Docker Compose v2+, 4–8 GB host RAM.

## Native Windows Installation
```powershell
cd CyberSentinel_AI  # Navigate to the cloned repository root
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
cd frontend
npm ci
cd ..
```

## Optional Dataset & Knowledge Rebuild (Only if Not Already Present)
```powershell
.\.venv\Scripts\python.exe scripts/download_datasets.py --profile sample
.\.venv\Scripts\python.exe scripts/preprocess_datasets.py --profile sample
.\.venv\Scripts\python.exe -m ml.train_model --profile sample
.\.venv\Scripts\python.exe scripts/build_knowledge_base.py
```

## Starting Locally
Terminal 1 (FastAPI backend):
```powershell
.\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8012
```
Terminal 2 (React SIEM frontend on `http://127.0.0.1:5173`):
```powershell
cd frontend
npm run dev
```

## Docker Installation
See `docs/docker_deployment.md` (`docker compose config`, `docker compose build`, `docker compose up -d`, gateway `http://127.0.0.1:8080`).
