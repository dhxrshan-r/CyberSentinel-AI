# CyberSentinel AI — FastAPI Reference

Generated directly from FastAPI OpenAPI `3.1.0` (95 endpoints).

- **Authentication**: Bearer `Authorization: Bearer <token>` or `cs_session` HttpOnly cookie + `X-CSRF-Token` on mutations.
- **Rate Limits**: Sliding-window per-IP buckets returning `HTTP 429` with `Retry-After`.
- **Safety Invariant**: All approval/containment endpoints preserve `executed=False` (simulation-only).

| Method | Path | Summary | Access Control |
|---|---|---|---|
| `GET` | `/` | Home | Public / Probe |
| `GET` | `/api/agents/status` | Agents Status | RBAC Authenticated |
| `GET` | `/api/agents/traces/{incident_id}` | Agent Trace For Incident | RBAC Authenticated |
| `GET` | `/api/alerts` | List Alerts Endpoint | RBAC Authenticated |
| `POST` | `/api/alerts/{alert_id}/acknowledge` | Acknowledge Alert Endpoint | RBAC Authenticated |
| `POST` | `/api/analyze/traffic` | Analyze Traffic Endpoint | RBAC Authenticated |
| `GET` | `/api/approvals` | List Approvals Endpoint | RBAC Authenticated |
| `POST` | `/api/approvals/{approval_id}/decision` | Decide Approval Endpoint | RBAC Authenticated |
| `POST` | `/api/auth/bootstrap` | Auth Bootstrap Endpoint | Public / Probe |
| `POST` | `/api/auth/login` | Auth Login Endpoint | Public / Probe |
| `POST` | `/api/auth/logout` | Auth Logout Endpoint | Public / Probe |
| `GET` | `/api/auth/me` | Auth Me Endpoint | RBAC Authenticated |
| `GET` | `/api/auth/status` | Auth Status Endpoint | Public / Probe |
| `GET` | `/api/auth/users` | Auth List Users Endpoint | RBAC Authenticated |
| `POST` | `/api/auth/users` | Auth Create User Endpoint | RBAC Authenticated |
| `POST` | `/api/correlated-incidents/{incident_id}/lifecycle` | Update Correlated Incident Lifecycle | RBAC Authenticated |
| `GET` | `/api/dashboard/summary` | Siem Dashboard Summary | RBAC Authenticated |
| `GET` | `/api/datasets/status` | Datasets Status | RBAC Authenticated |
| `POST` | `/api/demo` | Demo | RBAC Authenticated |
| `GET` | `/api/eda/plots` | Eda Plots | RBAC Authenticated |
| `GET` | `/api/events` | List Events Endpoint | RBAC Authenticated |
| `POST` | `/api/events/ingest` | Ingest Events Endpoint | RBAC Authenticated |
| `GET` | `/api/events/statistics` | Event Statistics Endpoint | RBAC Authenticated |
| `GET` | `/api/events/stream` | Stream Events Endpoint | RBAC Authenticated |
| `GET` | `/api/incidents` | Incidents | RBAC Authenticated |
| `POST` | `/api/incidents/{ident}/decision` | Decision | RBAC Authenticated |
| `GET` | `/api/incidents/{ident}/report` | Report | RBAC Authenticated |
| `GET` | `/api/incidents/{incident_id}/evidence` | Incident Evidence | RBAC Authenticated |
| `POST` | `/api/incidents/{incident_id}/feedback` | Incident Feedback | RBAC Authenticated |
| `GET` | `/api/investigations` | List Investigations Endpoint | RBAC Authenticated |
| `POST` | `/api/investigations/start` | Start Investigation Endpoint | RBAC Authenticated |
| `GET` | `/api/investigations/{investigation_id}` | Get Investigation Endpoint | RBAC Authenticated |
| `POST` | `/api/investigations/{investigation_id}/cancel` | Cancel Investigation Endpoint | RBAC Authenticated |
| `GET` | `/api/investigations/{investigation_id}/evidence` | Get Investigation Evidence Endpoint | RBAC Authenticated |
| `GET` | `/api/investigations/{investigation_id}/plan` | Get Investigation Plan Endpoint | RBAC Authenticated |
| `GET` | `/api/investigations/{investigation_id}/report` | Investigation Pdf Report | RBAC Authenticated |
| `POST` | `/api/investigations/{investigation_id}/resume` | Resume Investigation Endpoint | RBAC Authenticated |
| `GET` | `/api/investigations/{investigation_id}/status` | Get Investigation Status Endpoint | RBAC Authenticated |
| `GET` | `/api/investigations/{investigation_id}/stream` | Stream Investigation Endpoint | RBAC Authenticated |
| `GET` | `/api/investigations/{investigation_id}/trace` | Get Investigation Trace Endpoint | RBAC Authenticated |
| `GET` | `/api/jobs` | List Jobs Endpoint | RBAC Authenticated |
| `POST` | `/api/jobs/build-kb` | Start Build Kb Job | RBAC Authenticated |
| `POST` | `/api/jobs/download` | Start Download Job | RBAC Authenticated |
| `POST` | `/api/jobs/preprocess` | Start Preprocess Job | RBAC Authenticated |
| `POST` | `/api/jobs/sync-knowledge` | Start Sync Knowledge Job | RBAC Authenticated |
| `POST` | `/api/jobs/train-ml` | Start Train Ml Job | RBAC Authenticated |
| `GET` | `/api/jobs/{job_id}` | Get Job Status | RBAC Authenticated |
| `POST` | `/api/jobs/{job_id}/cancel` | Cancel Job Endpoint | RBAC Authenticated |
| `GET` | `/api/knowledge/collections` | Knowledge Collections | RBAC Authenticated |
| `POST` | `/api/knowledge/query` | Query Knowledge Endpoint | RBAC Authenticated |
| `POST` | `/api/knowledge/reindex` | Knowledge Reindex | RBAC Authenticated |
| `POST` | `/api/knowledge/search` | Knowledge Search | RBAC Authenticated |
| `GET` | `/api/knowledge/sources` | Knowledge Sources | RBAC Authenticated |
| `GET` | `/api/knowledge/status` | Knowledge Status | RBAC Authenticated |
| `POST` | `/api/knowledge/sync` | Knowledge Sync | RBAC Authenticated |
| `GET` | `/api/knowledge/sync/progress` | Knowledge Sync Progress | RBAC Authenticated |
| `GET` | `/api/llm/status` | Llm Status Endpoint | RBAC Authenticated |
| `GET` | `/api/logs/agents` | Agent Execution Logs | RBAC Authenticated |
| `GET` | `/api/models/calibration` | Models Calibration Endpoint | RBAC Authenticated |
| `GET` | `/api/models/generalization` | Models Generalization Endpoint | RBAC Authenticated |
| `GET` | `/api/models/metrics` | Models Metrics | RBAC Authenticated |
| `POST` | `/api/models/predict` | Models Predict | RBAC Authenticated |
| `GET` | `/api/models/registry` | Models Registry Endpoint | RBAC Authenticated |
| `POST` | `/api/models/rollback` | Models Rollback Endpoint | RBAC Authenticated |
| `GET` | `/api/models/status` | Models Status | RBAC Authenticated |
| `POST` | `/api/models/train` | Models Train | RBAC Authenticated |
| `POST` | `/api/models/{model_version}/promote` | Models Promote Endpoint | RBAC Authenticated |
| `GET` | `/api/monitoring/health` | Monitoring Health Endpoint | RBAC Authenticated |
| `POST` | `/api/monitoring/pause` | Monitoring Pause Endpoint | RBAC Authenticated |
| `POST` | `/api/monitoring/resume` | Monitoring Resume Endpoint | RBAC Authenticated |
| `GET` | `/api/monitoring/sources` | Monitoring Sources Endpoint | RBAC Authenticated |
| `POST` | `/api/monitoring/start` | Monitoring Start Endpoint | RBAC Authenticated |
| `GET` | `/api/monitoring/status` | Monitoring Status Endpoint | RBAC Authenticated |
| `POST` | `/api/monitoring/stop` | Monitoring Stop Endpoint | RBAC Authenticated |
| `POST` | `/api/replay/pause` | Replay Pause Endpoint | RBAC Authenticated |
| `POST` | `/api/replay/resume` | Replay Resume Endpoint | RBAC Authenticated |
| `POST` | `/api/replay/start` | Replay Start Endpoint | RBAC Authenticated |
| `GET` | `/api/replay/status` | Replay Status Endpoint | RBAC Authenticated |
| `POST` | `/api/replay/stop` | Replay Stop Endpoint | RBAC Authenticated |
| `GET` | `/api/reports/artifact/{filename}` | Get Report Artifact | RBAC Authenticated |
| `GET` | `/api/reports/catalog` | Reports Catalog Endpoint | RBAC Authenticated |
| `POST` | `/api/scan` | Run Scan | RBAC Authenticated |
| `GET` | `/api/security/audit` | Security Audit Endpoint | RBAC Authenticated |
| `GET` | `/api/security/status` | Security Status Endpoint | RBAC Authenticated |
| `GET` | `/api/system/cache/status` | System Cache Status Endpoint | RBAC Authenticated |
| `GET` | `/api/system/database/status` | System Database Status Endpoint | RBAC Authenticated |
| `GET` | `/api/system/deployment` | System Deployment Endpoint | RBAC Authenticated |
| `GET` | `/api/system/health` | System Health Endpoint | RBAC Authenticated |
| `GET` | `/api/system/performance` | System Performance Endpoint | RBAC Authenticated |
| `GET` | `/api/system/readiness` | System Readiness Endpoint | RBAC Authenticated |
| `GET` | `/api/tools/registry` | Tools Registry Endpoint | RBAC Authenticated |
| `GET` | `/api/training/progress` | Training Progress | RBAC Authenticated |
| `POST` | `/api/upload` | Upload | RBAC Authenticated |
| `GET` | `/healthz` | Healthz Probe | Public / Probe |
| `GET` | `/readyz` | Readyz Probe | Public / Probe |
| `GET` | `/reports/eda/{filename}` | Serve Eda Plot | RBAC Authenticated |
