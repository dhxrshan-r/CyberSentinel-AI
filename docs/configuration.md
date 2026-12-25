# CyberSentinel AI — Environment Configuration Reference

CyberSentinel AI centralizes environment parsing and startup validation in `core/config.py` while preserving backward-compatible existing environment variables.

## Deployment Profiles (`APP_ENV`)
- **`development`** (default): Localhost HTTP (`COOKIE_SECURE=false`), permissive local CORS origins (`127.0.0.1:8000`, `8012`, `5173`), deterministic fallback enabled.
- **`test`**: Used by `unittest` and isolated verification scripts with temporary SQLite databases.
- **`demonstration`**: Controlled `REPLAY` / `DEMO` fixtures (`MONITORING_ENABLED=false` until triggered), deterministic fallback enabled.
- **`production`**: Strict validation (`ENABLE_REAL_RESPONSES` must be `false`, wildcard `*` CORS forbidden, recommends `CYBERSENTINEL_AUTH_STRICT=true`, `CYBERSENTINEL_CSRF_STRICT=true`, `COOKIE_SECURE=true`, explicit `TRUSTED_HOSTS`, and shorter `SESSION_TTL_MINUTES=60`).

## Core Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `APP_ENV` | `development` | Active runtime profile (`development`, `test`, `demonstration`, `production`) |
| `APP_HOST` / `APP_PORT` | `127.0.0.1` / `8012` | FastAPI Uvicorn bind address and port |
| `ENABLE_REAL_RESPONSES` | `false` | **Safety invariant**: setting `true` fails startup; defensive containment remains simulation-only (`executed=False`) |
| `ENABLE_SIMULATED_RESPONSES` | `true` | Enables human-approved defensive simulation tracking |
| `ENABLE_DETERMINISTIC_FALLBACK` | `true` | Automatic fallback when LLM quota/connectivity is unavailable |
| `GEMINI_API_KEY` / `GEMINI_API_KEY_FILE` | unset | Google AI Studio key or Docker/VM secret file path |
| `LLM_PROVIDER` / `LLM_MODEL` | `gemini` / `gemini-3.5-flash-lite` | Primary LLM provider (`gemini`, `ollama`, `none`) |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Local Ollama endpoint |
| `CYBER_DB` / `DATABASE_PATH` | `./sentinel.db` | SQLite WAL database path |
| `CHROMA_PERSIST_DIRECTORY` | `./vector_db/chromadb` | Persistent ChromaDB directory |
| `MODELS_DIRECTORY` / `MODEL_REGISTRY_PATH` | `./models` / `./models/registry/registry_manifest.json` | ML artifact & registry storage |
| `REPORTS_DIRECTORY` / `BACKUPS_DIRECTORY` | `./reports` / `./backups` | Report PDFs & consistent SQLite/Chroma backups |
| `CYBERSENTINEL_AUTH_STRICT` | `false` (`true` in prod) | Require auth even before first user bootstrap |
| `CYBERSENTINEL_CSRF_STRICT` | `false` (`true` in prod) | Enforce double-submit CSRF cookie verification on mutations |
| `COOKIE_SECURE` | `false` (`true` for HTTPS) | Marks `cs_session` and `cs_csrf` cookies as `Secure` |
| `TRUSTED_HOSTS` | `127.0.0.1,localhost,testserver,backend` | Starlette `TrustedHostMiddleware` host allowlist |
| `CORS_ALLOWED_ORIGINS` | Localhost origins | Explicit comma-separated CORS origins (`*` rejected in production) |
| `SESSION_TTL_MINUTES` | `720` (`60` in prod template) | Sliding/bounded session lifetime |
| `RAG_CACHE_ENABLED` / `LLM_CACHE_ENABLED` | `true` / `true` | Multi-tier RAG and bounded LLM response caches |

Template files: `.env.example` (local/dev) and `.env.production.example` (container/private host).
