# CyberSentinel AI — Troubleshooting Guide

| Symptom / Message | Cause | Resolution |
|---|---|---|
| Investigation runs in `deterministic_fallback` (`LLM / Breaker: OPEN`) | `GEMINI_API_KEY` missing, or external Gemini API rate-limit/quota exceeded | Wait for recovery timeout (`HALF_OPEN` probe), verify API quota in Google AI Studio, or configure local Ollama (`LLM_PROVIDER=ollama`). Deterministic workflow remains functional. |
| `CICIDS2017` or `UNSW-NB15` marked `blocked` in dataset status | UNB interactive registration gate / UNSW HTTP 503 | Manually download official CSVs into `data/raw/cicids2017/` or `data/raw/unsw_nb15/` and re-run `scripts/preprocess_datasets.py`. |
| Windows Event Collector shows `unsupported_on_platform` | Running inside Linux container | Expected behavior: Linux containers cannot query native Windows Event Logs; use `FileLogCollector`, `DatasetReplayController`, or native Windows host execution. |
| `HTTP 429 Too Many Requests` on `/api/auth/login` | Failed login lockout (`5` failures / `300s`) or sliding-window rate limiter | Wait for `Retry-After` window (`300s` max for lockout) or verify credentials before retrying. |
| `HTTP 403 CSRF verification failed` | Cookie-authenticated `POST/PUT/DELETE` missing `X-CSRF-Token` | Ensure client reads `cs_csrf` / login `csrf_token` and sends `X-CSRF-Token` header. |
| Port `8012` or `8080` already in use | Existing service bound on localhost | Run backend on an unused port (e.g. `--port 8014`) and set `VITE_BACKEND_URL` for Vite dev. |
| Docker Desktop pipe error on Windows | Docker Desktop engine not started / low free host RAM | Launch Docker Desktop with >=4 GB RAM free, validate `docker compose config`, or run natively via `deploy/scripts/start.ps1 -Mode native`. |
