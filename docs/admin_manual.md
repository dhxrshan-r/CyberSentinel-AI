# CyberSentinel AI — Administrator Manual

## 1. User & Role Management (`Settings -> User Management`)
- **`Administrator`**: Full access including user provisioning, security audit logs (`/api/security/audit`), model promotion/rollback (`/api/models/{version}/promote`, `/api/models/rollback`), knowledge sync, monitoring controls, and approvals.
- **`Security Analyst`**: Event ingestion, replay controls, investigations, alert acknowledgement, and human approval decisions.
- **`Viewer`**: Read-only access to dashboards, alerts, reports, RAG search, and system health.

## 2. System Health & Background Jobs (`Settings -> System Health`)
- Monitor FastAPI `/readyz`, SQLite `WAL` quick check & migration level, ChromaDB `3,199`-doc readiness, active ML checksum status, `ProviderCircuitBreaker` state (`CLOSED`/`OPEN`/`HALF_OPEN`), RAG/LLM cache hit rates, and cooperative job cancellation (`DurableJobManager`).

## 3. Model Governance (`Intelligence -> Model Registry`)
- Inspect checksum integrity via `verify_version_integrity`. Promotion requires passing validation criteria and an `Administrator` session; rollback reverts atomically to `rollback_version`.

## 4. Backups, Knowledge Sync & Security Audits
- Create consistent backups before upgrades (`.\deploy\scripts\backup.ps1` / `deploy/scripts/backup.sh`).
- Review `Settings -> Audit Logs` (filterable by `blocked`/`denied`/`success`) for rate limits (`429`), failed logins (`lockout`), CSRF denials, and RBAC blocks (`403`).
