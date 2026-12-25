# CyberSentinel AI — Analyst User Manual

## 1. Initial Login & Dashboard
- On first startup (`0` users), sign-up prompts to create the single initial `Administrator` account (`/api/auth/bootstrap`). Afterward, sign in via `/api/auth/login`.
- **Dashboard**: Top horizontal charcoal navigation (`Dashboard`, `Logs & Events`, `Threats`, `AI Agents`, `Intelligence`, `Reports`, `Settings`). Displays `Critical`, `High`, `Medium`, `Low` KPI cards, `Active Alerts`, `Alerts Over Time`, `Alert Severity Distribution`, `Top Offenses`, `Recent Incidents`, `Alert Severity Breakdown`, and live SSE `Log Timeline` with `LIVE` / `REPLAY` / `DEMO` provenance badges.

## 2. Monitoring, Replay & Event Upload (`Logs & Events`)
- Start/stop **Controlled Dataset Replay** (`loghub`, `cicids2018`, or `demo_csv`) at configurable event rates. All replayed records carry explicit `REPLAY` / `DEMO` provenance.
- Configure authorized application log paths or upload CSV/JSON event batches (`<= 2 MB`, max `10,000` CSV rows).

## 3. Threats, Investigations & Human Approval (`Threats` & `AI Agents`)
- Click any alert to open the **Alert Detail Drawer** or inspect correlated incidents and **Human Approval Requests**.
- Pending high-impact defensive recommendations (`block_ip`, `isolate_endpoint`, `revoke_session`, `disable_account`) pause at LangGraph checkpoints until an authorized analyst clicks **Approve** or **Reject**. Approved actions strictly remain **simulation-only (`executed=False`)**.
- **AI Agents** visualizes the interactive React Flow dynamic LangGraph routing path, execution mode (`llm_agentic` vs `deterministic_fallback`), tool traces, and agent latency telemetry.

## 4. Hybrid RAG, Model Analytics & Reports (`Intelligence` & `Reports`)
- Query all 6 ChromaDB collections (`3,199` docs) using Hybrid Vector + BM25 + Exact CVE/MITRE ID lookup.
- Inspect ML metrics, calibration scores, LODO/LOFO generalization audits, and registry status under `Intelligence`.
- Download generated **ReportLab PDF Incident Reports** and technical audit JSON/Markdown artifacts under `Reports`.
