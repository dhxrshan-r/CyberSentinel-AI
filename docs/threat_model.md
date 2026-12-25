# CyberSentinel AI — Defensive Threat Model

| Asset / Surface | Threat Vector | Implemented Control | Residual Risk |
|---|---|---|---|
| Auth & Session Store | Brute force, credential stuffing, CSRF, session fixation | 5-attempt / 300s lockout, PBKDF2-200k, opaque SHA-256 session hash, `HttpOnly` cookie + `X-CSRF-Token`, rate limits | Localhost HTTP without TLS unless fronted by Nginx HTTPS (`nginx.production.conf`) |
| LLM / RAG Pipeline | Indirect prompt injection in logs or external feeds | `sanitize_untrusted_text()`, bounded `ToolRegistry` (zero arbitrary code execution), simulation-only `executed=False` | LLM provider rate limits trigger `deterministic_fallback` |
| File Upload & Archive Extraction | Oversized payload DoS, path traversal, ZipSlip | `2 MB` CSV limit, `safe_resolve_within()`, archive path validation, MIME/extension checks | Requires reverse proxy `client_max_body_size` in Nginx |
| Dataset & Knowledge Downloader | SSRF against metadata/private IPs | `validate_outbound_url()` domain allowlist + private/link-local IP block | Outbound HTTPS required when running manual/scheduled intel sync |
| ML Artifacts & Registry | Tampered `.joblib` deserialization | Registry SHA-256 checksums (`init_artifacts.py`, `verify_version_integrity`) before promotion/load | Host filesystem write access must stay restricted (`chmod`/non-root `cybersentinel`) |
| Background Workers & SQLite | Deadlocks, orphan test threads, SQL injection | SQLite WAL + `busy_timeout=5000`, parameterized SQL everywhere, cooperative `DurableJobManager` cancellation | Single-host SQLite write lock limits multi-node horizontal write scaling |
