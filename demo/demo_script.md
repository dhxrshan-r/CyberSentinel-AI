# CyberSentinel AI — Live Demonstration Script (4–5 Minutes)

1. **00:00–00:25 — Introduction & Problem**: Explain SOC alert fatigue, fragmented threat feeds, and why black-box LLMs + single-split ML fall short.
2. **00:25–00:50 — Architecture & Stack**: Briefly walk through `docs/diagrams/architecture_diagrams.md` (FastAPI, LangGraph 8 agents / 15 tools, Hybrid RAG over `3,199` docs, XGBoost + 5-layer unknown detector, SQLite WAL, React SIEM).
3. **00:50–01:15 — Secure Login & Dashboard (`reports/screenshots/phase8/demo/`)**: Sign in via `/api/auth/login` (never display plaintext secrets), show top horizontal charcoal SIEM nav, severity cards, Active Alerts, and SSE Log Timeline.
4. **01:15–01:50 — Controlled `REPLAY` Ingestion (`Logs & Events`)**: Trigger `loghub` replay; highlight explicit `REPLAY` provenance tags and bounded queue throughput (`0` silent drops).
5. **01:50–02:35 — Dynamic Supervisor & Agent Workflow (`AI Agents`)**: Open the generated investigation, show React Flow conditional path, tool execution audit, and execution mode (`llm_agentic` vs `deterministic_fallback`).
6. **02:35–03:05 — Hybrid RAG Evidence (`Intelligence`)**: Query `CVE-2021-44228` and `T1110`; show exact ID match + ChromaDB + BM25 + RRF citations.
7. **03:05–03:35 — Human Approval Gate (`Threats`)**: Inspect pending recommendation; approve as `Administrator` / `Security Analyst` and explicitly point out `executed=False` simulation-only enforcement.
8. **03:35–04:00 — PDF Report & Model Governance**: Download ReportLab PDF incident report; show `cicids2018-xgboost-v2.0-202612171641` in Model Registry alongside honest `1.30%` unseen DoS LODO metrics.
9. **04:00–04:30 — Failure Recovery & System Health (`Settings -> System Health`)**: Demonstrate `ProviderCircuitBreaker` fallback (`deterministic_fallback`), SQLite `WAL` health, and `3,199` ChromaDB doc status.
10. **04:30–05:00 — DevSecOps & Conclusion**: Show `compose.yaml`, GitHub Actions CI/Security workflows, and test summary (`61+` backend / `26` frontend tests).

> **Automated Execution**: Run `.\.venv\Scripts\python.exe scripts/verify_demo.py` and `node scripts/capture_demo.mjs` (or follow `docs/docker_deployment.md`). Label any accelerated playback explicitly.
