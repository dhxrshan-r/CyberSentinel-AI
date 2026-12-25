# CyberSentinel AI — LinkedIn Project Announcement Draft

I built **CyberSentinel AI** — an end-to-end defensive Cybersecurity Threat Detection & Enterprise SIEM platform combining **LangGraph multi-agent orchestration**, **Hybrid RAG**, **Machine Learning**, and **DevSecOps engineering**.

### Why I Built It
SOC teams deal with fragmented CVE/MITRE feeds, noisy rule alerts, ungrounded LLM wrappers, and ML evaluations that look great on random splits yet struggle on unseen traffic captures. I wanted a system where every prediction, retrieved citation, agent step, and human-approved recommendation is traceable, testable, and safe.

### Architecture & Engineering Highlights
- **8 Specialized Agents + Dynamic LangGraph Supervisor**: Conditional routing across Log Analysis, Threat Detection, Investigation, Knowledge Retrieval, Risk Assessment, Response, and Reporting with 15 typed defensive tools and persistent SQLite checkpoints.
- **Hybrid RAG over 3,199 Threat-Intel Records**: Combines `ChromaDB` (`all-MiniLM-L6-v2`), `BM25`, exact `CVE`/`MITRE` ID lookup, Reciprocal Rank Fusion, and a 3-tier cache (`108.87 ms` cold / `15.99 ms` warm mean retrieval latency on benchmarks).
- **ML Governance & Honest Generalization**: `XGBoost` (`99.90%` held-out accuracy on `CSE-CIC-IDS2018`) paired with a 5-layer unknown-threat pipeline and Leave-One-Capture-Day-Out audits showing why unseen DoS traffic (`1.30%` recall) still requires human triage rather than blind automation.
- **Enterprise Charcoal SIEM UI (`React` + `TypeScript`)**: Top-navigation SIEM dashboard, SSE log timeline with explicit `LIVE` / `REPLAY` / `DEMO` provenance, React Flow agent graphs, PDF incident reports, and code-split bundles (`43.61 kB` entry JS).
- **Security & Reliability**: PBKDF2 auth, atomic admin bootstrap, RBAC, CSRF, rate limiting, `ProviderCircuitBreaker` fallback, SQLite `WAL` (`4.36x` write speedup), multi-stage Docker/Nginx SSE configs, GitHub Actions CI/Security workflows, and **`61` backend + `26` frontend tests** verified alongside live Edge CDP browser E2E checks.

### Lessons Learned
Real-world security AI requires strict guardrails (`executed=False` simulation-only actions + human approval), honest unseen-attack benchmarks, and resilient circuit-breaker fallbacks when external LLM quotas or datasets hit real-world limits.

Repository: `<GITHUB_REPO_URL>`

#CyberSecurity #AgenticAI #LangGraph #MachineLearning #RAG #FastAPI #React #DevSecOps #BlueTeam
