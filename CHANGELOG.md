# Changelog

All notable milestones for **CyberSentinel AI** are documented in this file.

## [1.0.0-rc.1] — 2026-12-22 (Phase 8 Delivery Release Candidate)
### Added
- Unified environment profiles (`core/config.py`), `TrustedHostMiddleware`, HTTPS `COOKIE_SECURE` toggle, and container `/healthz` & `/readyz` probes.
- Multi-stage non-root `Dockerfile` (`python:3.12-slim`), unprivileged Nginx `frontend/Dockerfile`, SSE-safe `deploy/nginx/`, `compose.yaml`, `compose.production.yaml`, and `deploy/scripts/init_artifacts.py`.
- GitHub Actions CI, Security, Docker, Release workflows, Dependabot config, and CycloneDX SBOMs (`reports/phase8/sbom/`).
- PowerShell and Bash deployment, backup, restore, and rollback scripts (`deploy/scripts/`).
- Complete technical documentation (`docs/`), 15 Mermaid diagrams, OpenAPI reference (`95` paths), ReportLab technical report PDF, portfolio/resume/LinkedIn assets, demonstration suite, and interview prep guide.

## [0.7.0] — 2026-12-22 (Phase 7 Hardening & Optimization)
- Implemented `security/` hardening (PBKDF2 auth, session TTL, double-submit CSRF, sliding-window rate limits, SSRF & ZipSlip checks, security audit logs).
- Enabled SQLite `WAL` mode, `25` indexes, migrations, and online `sqlite3.backup()` (`-88.63%` read latency, `4.36x` writes).
- Added 3-tier `RAG_CACHE` (`-95.07%` cold / `-83.38%` warm latency), `ProviderCircuitBreaker`, `DurableJobManager`, code-split React chunks (`43.61 kB` entry), and model governance UI.

## [0.6.0] — 2026-12-17 (Phase 6 Enterprise SIEM Dashboard)
- Delivered React + TypeScript + Vite traditional charcoal SIEM frontend matching horizontal top-nav enterprise SIEM proportions.

## [0.5.0] — 2026-12-16 (Phases 1–5 Foundation)
- Built dataset ingestion (`CSE-CIC-IDS2018`, `LogHub`), XGBoost + 5-layer unknown-threat detection, 6-collection ChromaDB + BM25 Hybrid RAG (`3,199` docs), dynamic 8-agent LangGraph orchestration, real-time monitoring/replay, and human-in-the-loop simulation-only approvals (`executed=False`).
