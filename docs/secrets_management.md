# CyberSentinel AI — Secrets Management & Administrator Recovery

## 1. Secret Handling Principles
- **Never commit secrets**: `.env`, `.env.local`, `.env.production`, `*.key`, `*.pem`, `secrets/`, and `sentinel.db` are explicitly excluded in `.gitignore` and `.dockerignore`.
- **No frontend exposure**: No `VITE_` build-time environment variable ever receives `GEMINI_API_KEY`, `NVD_API_KEY`, or session secrets; API keys remain strictly server-side.
- **No Docker image embedding**: Secrets must not be passed via Docker `ARG` or `ENV` baked into image layers; pass runtime secrets via `--env-file` or `*_FILE` mounted read-only secret files (e.g., `GEMINI_API_KEY_FILE=/run/secrets/gemini_api_key`).
- **Redaction**: `security/input_validation.py` (`redact_secrets`) strips Google API key patterns (`AIza...`) and Bearer tokens before storing logs or returning responses.
- **Startup & Error Safety**: `security/headers.py` masks unhandled HTTP 500 stack traces behind `{detail, error_type}` without printing environment dumps.

## 2. Administrator Initialization & Recovery
- **Zero Default Passwords**: No built-in admin password exists. First-user initialization uses atomic SQLite `BEGIN EXCLUSIVE` locking in `POST /api/auth/bootstrap` (`security/auth.py`).
- **Single-Use Bootstrap**: Once an active user exists (`count_users() > 0`), `/api/auth/bootstrap` rejects all subsequent calls with `HTTP 409`.
- **Recovery Procedure (Authorized Host Access Required)**:
  1. Connect to the host running CyberSentinel AI and verify no unauthorized processes hold `sentinel.db`.
  2. Back up the database first (`deploy/scripts/backup.ps1` or `deploy/scripts/backup.sh`).
  3. Run an interactive local Python snippet inside `.venv` (or container `exec`) using `security.auth.create_user(...)` or `getpass` to reset/provision an Administrator account without placing the plaintext password in shell history or logs.
  4. Immediately log in, rotate compromised keys (`GEMINI_API_KEY`), and inspect `/api/security/audit`.
