# CyberSentinel AI — Multi-Agent LangGraph Architecture

## 1. Dynamic Supervisor & Conditional Routing
`agents/supervisor.py` and `agents/orchestrator.py` validate a typed 29-field `InvestigationState` (`agents/state.py`) and dynamically route across specialized agents instead of forcing a static pipeline:
- **Authentication Incident**: `Log Analysis -> Threat Detection -> Investigation -> Knowledge Retrieval -> Risk Assessment -> Response -> Reporting`
- **Network Traffic Anomaly**: `Threat Detection -> Investigation -> Knowledge Retrieval -> Risk Assessment -> Response -> Reporting`
- **CVE / MITRE Vulnerability Query**: `Knowledge Retrieval -> Risk Assessment (if asset context exists) -> Reporting`
- **Historical Incident Query**: `Memory Retrieval -> Investigation -> Reporting`
- **Unsupported / Out-of-Scope Input**: `Input Validation -> Insufficient-Evidence Termination`

## 2. Execution Bounds & Resilience
- `MAX_AGENT_STEPS=20`, `MAX_RETRIEVAL_RETRIES=3`, `MAX_PLAN_REVISIONS=3`, `MAX_TOOL_RETRIES=2`, `INVESTIGATION_TIMEOUT_SECONDS=120`.
- **Execution Modes**: Clearly separated in state and telemetry:
  - `llm_agentic`: Gemini `gemini-3.5-flash-lite` or Ollama synthesis (`9,095.31 ms` uncached / `587.17 ms` cached in Subphase 7.3).
  - `hybrid_execution`: Partial LLM + deterministic stages.
  - `deterministic_fallback`: Explicit rule/evidence pipeline (`5,133.90 ms`, `0` LLM calls) activated automatically when `GEMINI_API_KEY` is absent or `ProviderCircuitBreaker` is `OPEN` (`CLOSED -> OPEN -> HALF_OPEN` single-flight recovery).
- **Persistent Checkpointing & Approval**: `agents/checkpointer.py` persists `lg_checkpoints`, `lg_blobs`, and `lg_writes` in SQLite; high-impact recommendations pause via LangGraph `interrupt` until `POST /api/approvals/{id}/decision` resumes (`Command(resume=...)`).
