# CyberSentinel AI — Deployment Architecture

CyberSentinel AI supports three clear deployment profiles aligned with its embedded SQLite (`WAL`), ChromaDB, and single-host resource footprint.

## Profile A — Local Demonstration (Default Recommended)
- **Topology**: Docker Compose (`127.0.0.1:8080`) or native Windows `.venv` (`127.0.0.1:8012` + `5173`).
- **Storage**: Embedded SQLite (`WAL`, `busy_timeout=5000`), ChromaDB (`3,199` docs), local `models/` (`cicids2018-xgboost-v2.0-202612171641`).
- **Telemetry**: `REPLAY` & `DEMO` fixtures (`is_demo` preserved); native Windows Event Logs when running directly on Windows (`unsupported_on_platform` on Linux containers).
- **AI Execution**: Gemini (`gemini-3.5-flash-lite`) via `ProviderCircuitBreaker` with automatic `deterministic_fallback`.

## Profile B — Private Single-Host Deployment
- **Topology**: Linux VM / private server using `compose.yaml` + `compose.production.yaml` behind Nginx TLS reverse proxy (`deploy/nginx/nginx.production.conf`).
- **Security**: `APP_ENV=production`, `CYBERSENTINEL_AUTH_STRICT=true`, `CYBERSENTINEL_CSRF_STRICT=true`, `COOKIE_SECURE=true`, explicit `TRUSTED_HOSTS` & `CORS_ALLOWED_ORIGINS`, `cap_drop: ALL`, `no-new-privileges`, read-only frontend filesystem, scheduled SQLite/Chroma backups.

## Profile C — Future Scalable Architecture (Documented Design Only)
- Not implemented in Phase 8 to prevent unnecessary complexity on 7–8 GB workstations:
  - PostgreSQL + pgvector or external vector service replacing embedded SQLite single-writer locks.
  - Distributed Celery/Redis queue for horizontal worker scaling across multiple API pods.
  - External OIDC/SSO identity provider & cloud KMS secrets manager.
