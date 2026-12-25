# CyberSentinel AI — Deployment Runbook

## 1. Pre-Release Checklist & Preflight
1. Verify security gate (`reports/phase8/security_gate.json`) matches target deployment tier.
2. Run preflight validation:
   ```powershell
   .\deploy\scripts\preflight.ps1
   ```
3. Create a consistent pre-change backup:
   ```powershell
   .\deploy\scripts\backup.ps1
   ```

## 2. Starting & Verifying Services
- **Native Windows Host**:
  ```powershell
  .\deploy\scripts\start.ps1 -Mode native -Port 8012
  ```
- **Docker Compose (Local / Private Host)**:
  ```powershell
  .\deploy\scripts\start.ps1 -Mode docker
  ```
- Verify probes:
  - `GET http://127.0.0.1:8080/healthz` -> `200 {"status":"ok",...}` (Docker) or `http://127.0.0.1:8012/healthz` (Native)
  - `GET /readyz` -> `200 {"ready":true,...}`
- First-time setup: open the UI and create the single initial `Administrator` account via `/api/auth/bootstrap`.

## 3. Graceful Shutdown
- Native: press `Ctrl+C` so FastAPI lifespan executes `shutdown_job_managers()` and `shutdown_monitoring_services()`.
- Docker: run `.\deploy\scripts\stop.ps1 -Mode docker` (executes `docker compose down` without `-v`, preserving volumes).
