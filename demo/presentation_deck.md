# CyberSentinel AI — 15-Slide Project Presentation Deck

> **Format Note**: `python-pptx` is not installed in the `.venv` environment; this deck is provided as structured presentation-ready Markdown referencing verified project screenshots and diagrams.

---

## Slide 1 — Title
**CyberSentinel AI — Autonomous Cybersecurity Threat Detection and Response System**
*Defensive Multi-Agent SIEM · Hybrid RAG · Verified ML Governance · DevSecOps*

## Slide 2 — Business Problem
- SOC analysts face overwhelming false positives, manual CVE/MITRE cross-referencing, opaque ML alerts, and unsafe autonomous scripts.

## Slide 3 — Why the Problem Matters
- Alert fatigue delays triage (`MTTR`), ungrounded LLMs hallucinate threat intelligence, and random-split ML accuracy hides cross-day drift.

## Slide 4 — Proposed Solution
- An auditable, local-first defensive SIEM combining XGBoost + 5-layer anomaly triage, Hybrid RAG (`3,199` docs), dynamic 8-agent LangGraph orchestration, and human-in-the-loop simulation (`executed=False`).

## Slide 5 — System Architecture
- Diagram: `docs/diagrams/architecture_diagrams.md` (#1 Complete System Architecture).

## Slide 6 — Technology Stack
- FastAPI · LangGraph · Gemini 3.5 Flash-Lite / Ollama · ChromaDB + BM25 · XGBoost + Scikit-Learn · SQLite WAL · React + TypeScript + Vite · Docker + Nginx · GitHub Actions.

## Slide 7 — ML Pipeline & Honest Generalization
- Active model: `cicids2018-xgboost-v2.0-202612171641` (`99.90%` accuracy, `0.99872` weighted F1, zero train/test feature-duplicate leakage).
- Leave-One-Capture-Day-Out audit transparently flags `1.30%` unseen DoS recall (`AUC 0.02599`) — not marketed as a zero-day detector.

## Slide 8 — Agentic AI Workflow
- Dynamic LangGraph Supervisor + 8 specialized agents + 15 typed defensive tools + bounded reflection (`MAX_AGENT_STEPS=20`) + `ProviderCircuitBreaker`.
- Visual: `reports/screenshots/phase8/final/agent_operations.png`.

## Slide 9 — Hybrid RAG Architecture
- Semantic (`all-MiniLM-L6-v2`) + BM25 + Exact CVE/MITRE lookup + RRF + relevance gating + 3-tier cache (`108.87 ms` cold / `15.99 ms` warm mean latency).

## Slide 10 — Real-Time Monitoring & Provenance
- Windows Event Log (Windows hosts only), allowlisted file tailer, bounded SQLite queue (`39.68 events/s`, `0` silent drops), explicit `LIVE`/`REPLAY`/`DEMO` labels.

## Slide 11 — Enterprise SIEM Dashboard
- Horizontal charcoal SIEM (`#20232B` / `#171A21`) preserving traditional SOC layout.
- Visual: `reports/screenshots/phase8/final/dashboard_1366x768.png`.

## Slide 12 — Security & Human Approval
- PBKDF2-200k auth, single-use admin bootstrap, RBAC, CSRF, rate limits, SSRF/ZipSlip guards, and mandatory human approval with `executed=False`.

## Slide 13 — Performance & Testing Results
- `61+` backend tests, `26` frontend tests, `7/7` recovery tests, `13` browser E2E screenshots (`0` console errors), `-88.63%` SQLite read latency, `-95.32%` entry JS chunk size (`43.61 kB`).

## Slide 14 — Deployment Architecture & Limitations
- Multi-stage non-root Docker/Nginx (`127.0.0.1:8080`), GitHub Actions CI/Security, Cyclonedx SBOMs; honest blocks: Docker daemon inactive locally, `7.24 GB` RAM, `CICIDS2017`/`UNSW-NB15` upstream access gates, public deployment `BLOCKED`.

## Slide 15 — Conclusion & Future Enhancements
- Reproducible defensive AI blueprint; next steps include PostgreSQL + pgvector migration, Python 3.12 container builds in CI, and expanded cross-dataset validation.
