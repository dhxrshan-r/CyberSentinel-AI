# CyberSentinel AI — Autonomous Cybersecurity Threat Detection and Response System

- **Repository URL**: `<GITHUB_REPO_URL>`
- **Live Demonstration URL**: `<LIVE_DEMO_URL>`

## Short Description
A local-first defensive Agentic AI and Enterprise SIEM platform combining XGBoost network-flow classification, Hybrid RAG (`ChromaDB` + `BM25` + `RRF`) over `3,199` threat-intelligence documents, dynamic `LangGraph` multi-agent orchestration, RBAC/CSRF security hardening, and simulation-only human-in-the-loop response governance.

## Problem Statement
Security analysts struggle with noisy alerts, ungrounded LLM assistants that invent citations, brittle ML classifiers whose random-split accuracy hides cross-day drift, and fragmented monitoring consoles.

## Solution Overview
CyberSentinel AI integrates real-world cybersecurity feeds (`CSE-CIC-IDS2018`, `LogHub`, `MITRE ATT&CK`, `NVD CVE`, `CISA KEV`, `OWASP`, `NIST CSF 2.0`, `Sigma`) into a unified defensive platform where every ML score, RAG citation, dynamic LangGraph step, and human-approved remediation (`executed=False`) is auditable.

## Key Features & Architecture
- **Dynamic 8-Agent LangGraph Supervisor**: Conditional routing across `Log Analysis`, `Threat Detection`, `Investigation`, `Knowledge Retrieval`, `Risk Assessment`, `Response`, and `Reporting` with `15` typed defensive tools and SQLite checkpoint interruption/resumption.
- **Hybrid Agentic RAG**: Semantic vectors + BM25 + exact `CVE`/`MITRE` ID lookup + Reciprocal Rank Fusion + 3-tier `RAG_CACHE` reducing cold RAG mean latency by `95.07%` (`2,206.64 ms -> 108.87 ms`) and warm cached mean latency to `15.99 ms`.
- **ML Governance & Honest Generalization**: Preserves `cicids2018-xgboost-v2.0-202612171641` (`99.90%` held-out accuracy) alongside LODO/LOFO unseen-attack audits, probability calibration, and SHA-256 registry promotion/rollback.
- **Enterprise SIEM UI**: React + TypeScript charcoal SIEM (`43.61 kB` code-split entry JS, `0` console errors in live CDP E2E) with SSE log timeline, `REPLAY`/`DEMO`/`LIVE` provenance, React Flow workflow graph, and ReportLab PDF export.
- **Security & DevSecOps**: PBKDF2-200k auth, atomic admin bootstrap, RBAC, CSRF, rate limiting, SQLite `WAL` (`4.36x` write speedup), multi-stage Dockerfiles, SSE-safe Nginx proxy, GitHub Actions CI/Security workflows, and CycloneDX SBOMs.

## Screenshots
See `reports/screenshots/phase8/final/` (`dashboard_1366x768.png`, `agent_operations.png`, `intelligence_generalization.png`, `settings_health.png`).

## Known Limitations
Unseen capture-day `DoS` detection remains `1.30%` recall at `5%` validation FPR (not a zero-day detector); `CICIDS2017` and `UNSW-NB15` require manual acquisition; public deployment gate remains `BLOCKED` pending PostgreSQL scaling and staged dependency upgrades.
