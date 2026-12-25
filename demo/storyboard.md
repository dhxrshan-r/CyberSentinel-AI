# CyberSentinel AI — Demonstration Video Storyboard

| Timecode | Screen / Route | Visual Action | Key Evidence Shown |
|---|---|---|---|
| `00:00–00:20` | Slide 1–2 | Title & SOC problem framing | Alert overload, ungrounded RAG, generalization limits |
| `00:20–00:45` | `architecture_diagrams.md` | Pan system diagram | FastAPI, LangGraph, ChromaDB, XGBoost, SQLite WAL |
| `00:45–01:10` | `/login` -> `/` | Sign in; show KPI cards & alerts | Charcoal SIEM layout, `0` console errors |
| `01:10–01:40` | `/logs` | Start `loghub` replay (`limit=5`) | `REPLAY` badge in Log Timeline, queue metrics |
| `01:40–02:30` | `/agents` | Inspect investigation & React Flow graph | Conditional path, 15-tool registry trace |
| `02:30–03:00` | `/intelligence` | Search `CVE-2021-44228` & `T1110` | Exact ID match + RRF citations |
| `03:00–03:30` | `/threats` | Approve pending mitigation | `executed=False` badge + audit trail |
| `03:30–04:15` | `/reports` & `/intelligence` | Download PDF; inspect Registry | Valid `%PDF`, `1.30%` LODO DoS note |
| `04:15–04:35` | `/settings` | Open `System Health` & `Audit Logs` | `WAL`, `3199 docs`, `ProviderCircuitBreaker` |
| `04:35–05:00` | Terminal / CI | Show `compose.yaml`, CI YAMLs & summary | All automated test counts verified |
