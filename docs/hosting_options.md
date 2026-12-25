# CyberSentinel AI — Hosting Options Assessment

| Hosting Tier | Feasibility | Minimum Sizing Recommendation | Key Trade-offs |
|---|---|---|---|
| **Local Workstation (Windows / Docker Desktop)** | **Recommended (Profile A)** | 4+ vCPU, 8 GB RAM (verified on 7.24 GB host), 5+ GB free disk | Zero cloud cost; native Windows Event Log support outside Linux containers. |
| **Private Linux VPS / VM (Single-Host Docker)** | **Recommended (Profile B)** | 2–4 vCPU, **4–8 GB RAM** (`sentence-transformers` + ChromaDB + XGBoost peak ~708 MB Python RSS + OS), 20+ GB SSD | Full SSE streaming support, persistent block volume for SQLite WAL, TLS reverse proxy (`nginx.production.conf`), private VPN/allowlist access. |
| **Free-Tier PaaS (512 MB RAM containers)** | **Not Feasible** | Insufficient RAM | PyTorch/sentence-transformers + ChromaDB + XGBoost exceed 512 MB memory limits and risk OOM termination; ephemeral filesystems lose `sentinel.db` & `vector_db/`. |
| **Managed Multi-Node Kubernetes** | **Deferred (Profile C)** | Requires DB migration first | Embedded SQLite WAL is single-host; multi-replica writes require PostgreSQL before horizontal scaling. |

## Mandatory Infrastructure Requirements
- Persistent writable storage for `sentinel.db`, `backups/`, `reports/`, and `vector_db/chromadb/`.
- Reverse proxy with disabled SSE buffering (`proxy_buffering off`, 3600s read timeout).
- Outbound HTTPS (443) only if live Gemini or NVD/CISA/MITRE threat-intel sync is enabled.
