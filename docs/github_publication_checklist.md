# GitHub Repository Publication Checklist

## 1. Sensitive & Large Artifacts Excluded via `.gitignore`
The following local-only files MUST remain untracked and excluded before initializing/pushing Git:
- Secrets & environment: `.env`, `.env.local`, `.env.production`, `*.key`, `*.pem`, `secrets/`
- Databases & backups: `sentinel.db*`, `backups/`, `logs/`
- Large raw/processed datasets & binary indexes: `data/raw/`, `data/processed/`, `data/knowledge/mitre_attack/`, `data/knowledge/nvd_cve/`, `data/knowledge/cisa_kev/`, `vector_db/`, `models/*.joblib`
- Envs & build caches: `.venv/`, `frontend/node_modules/`, `frontend/dist/`, `__pycache__/`, `.pytest_cache/`
- Temporary/verbose scan dumps: `reports/phase8/pip_audit_*.json`, `reports/phase8/npm_audit_*.json`, `reports/phase8/bandit_*.json`, `reports/*.pdf`

## 2. Intended Tracked Repository Scope
- Application source: `app.py`, `dashboard.html`, `agents/`, `core/`, `database/`, `ml/`, `monitoring/`, `rag/`, `security/`, `tools/`, `config/`, `scripts/`, `tests/`, `frontend/src/`
- Packaging & DevSecOps: `Dockerfile`, `frontend/Dockerfile`, `compose.yaml`, `compose.production.yaml`, `.dockerignore`, `frontend/.dockerignore`, `.env.example`, `.env.production.example`, `requirements.txt`, `requirements-dev.txt`, `deploy/`, `.github/`
- Documentation & verified demo assets: `README.md`, `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `DATASET_INTEGRATION_MANUAL.md`, `docs/`, `demo/`, selected sanitized reports/screenshots (`reports/phase8/final_security_gate.json`, `reports/screenshots/phase8/final/`)

## 3. Safe Manual Publication Commands (Execute Only When Ready & Authorized)
1. Review `docs/license_and_attribution.md` and add a chosen `LICENSE` file.
2. Initialize repository and inspect untracked file list BEFORE staging (`never run blind git add . without checking`):
```powershell
git init -b main
git status --ignored
git add README.md SECURITY.md CHANGELOG.md CONTRIBUTING.md DATASET_INTEGRATION_MANUAL.md
git add .gitignore .dockerignore .env.example .env.production.example Dockerfile compose.yaml compose.production.yaml requirements.txt requirements-dev.txt
git add app.py dashboard.html agents core database ml monitoring rag security tools config scripts tests deploy docs demo .github frontend/src frontend/index.html frontend/package.json frontend/package-lock.json frontend/*.config.* frontend/tsconfig*.json frontend/Dockerfile frontend/.dockerignore
git status
```
3. Verify zero secrets staged (`git diff --cached | Select-String "AIza"` returns nothing), commit, add your authorized remote, and push manually.
