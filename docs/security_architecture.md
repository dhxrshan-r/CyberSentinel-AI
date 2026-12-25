# CyberSentinel AI — Security Architecture

## 1. Authentication, Session & RBAC Model
- **Password Hashing**: PBKDF2-HMAC-SHA256 (`200,000` iterations, 16-byte `secrets.token_bytes` salt).
- **Atomic Bootstrap**: `POST /api/auth/bootstrap` uses thread + SQLite `BEGIN EXCLUSIVE` locking and permits only 1 initial Administrator creation (`HTTP 409` once initialized).
- **Roles (`security/permissions.py`)**:
  - `Administrator`: All routes including user management, `/api/security/*`, `/api/models/{version}/promote`, `/api/models/rollback`.
  - `Security Analyst`: Ingestion, replay, monitoring control, investigations, alert acknowledgement, approval decisions.
  - `Viewer`: Read-only dashboards, alerts, investigations, knowledge search, reports, health probes.
- **Sessions & CSRF**: `user_sessions` table stores SHA-256 hashes of opaque bearer/cookie tokens (`cs_session` `HttpOnly`, `SameSite=Lax`, optional `Secure`) and double-submit `X-CSRF-Token` validation.

## 2. Hardening Controls (`security/` & `core/config.py`)
- `TrustedHostMiddleware` + explicit `CORS_ALLOWED_ORIGINS` (`*` disallowed in production).
- Security HTTP headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, `Cache-Control: no-store` on `/api/*`.
- Sliding-window IP/bucket rate limits returning `429 Retry-After` and logged to `security_audit_logs`.
- Input limits (`2 MB` CSV, `1 MB` JSON, `10,000` CSV rows), ZipSlip archive verification, `safe_resolve_within()` path canonicalization, SSRF outbound URL allowlisting (`validate_outbound_url`), prompt-injection sanitization, secret redaction, and mandatory `ENABLE_REAL_RESPONSES=false` (`executed=False`).
