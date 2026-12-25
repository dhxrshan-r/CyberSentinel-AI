# CyberSentinel AI — Security Documentation

## 1. Threat Model & Trust Boundaries
CyberSentinel AI is a defensive research, triage, and simulation-only SIEM platform designed for **authorized localhost or private single-host environments**.

| Trust Boundary | Threats Considered | Mitigations Implemented |
| :--- | :--- | :--- |
| **External Browser -> Nginx (`127.0.0.1:8080`)** | Clickjacking, MIME sniffing, referrer leakage, unauthenticated access | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, localhost-only port binding |
| **Nginx -> FastAPI Backend (`:8012`)** | Direct backend exposure, host-header spoofing, cross-origin CSRF | Backend port `8012` is internal-only in Docker Compose; `TrustedHostMiddleware`, explicit CORS allowlists, double-submit `X-CSRF-Token` |
| **Untrusted Logs / CSV / RAG Inputs** | Prompt injection, path traversal, ZipSlip, SSRF, oversized payloads | `sanitize_untrusted_text()`, `safe_resolve_within()`, `validate_outbound_url()`, upload size caps, read-only model/data mounts |
| **AI Agent -> System Actions** | Uncontrolled autonomous actions, hallucinated execution | Typed 15-tool registry, human-in-the-loop approval checkpoints, strict **`executed=False`** simulation-only invariant |
| **Container Runtime** | Privilege escalation, root compromise | Non-root `USER cybersentinel` and `USER 101`, `privileged=false`, `no-new-privileges:true`, pinned base-image digests |

## 2. Authentication Security
- **Password Storage**: `PBKDF2-HMAC-SHA256` with `200,000` iterations and random 16-byte salt (`security/auth.py`).
- **Bootstrap**: Atomic, single-use `/api/auth/bootstrap` (`409 Conflict` once an administrator exists). Zero hardcoded default application accounts.
- **Lockout & Sessions**: Account lockout after `5` consecutive failed logins (`300s`), revocable server-side sessions with TTL, and audit logging of authentication events.
- **Administrator Recovery**: Local TTY-only CLI (`deploy/scripts/recover_admin.py`) requires interactive `getpass` input, preserves existing role/data, revokes existing sessions, clears lockout, and logs the recovery event. Non-TTY execution exits safely with code `1`.

## 3. Role-Based Access Control (RBAC)
Three roles are enforced server-side on API endpoints:
- **`Administrator`**: Full access to system health, audit logs, user management, replay/monitoring controls, model registry promotion/rollback, and approvals.
- **`Security Analyst`**: Incident investigation, alert triage, RAG intelligence, and approval workflows (restricted from admin-only system/audit actions).
- **`Viewer`**: Read-only dashboard and status access (`403 Forbidden` on audit logs, replay triggers, and administrative mutations).

## 4. Secret Management
- Secrets (e.g., `GEMINI_API_KEY`) are loaded solely from `.env` or environment variables and are **never** hardcoded, logged, or committed.
- `.gitignore` excludes `.env`, `.env.local`, `.env.production`, `*.key`, `*.pem`, `secrets/`, `sentinel.db`, and `backups/`.
- Verification scripts (`scripts/verify_docker_live.py`) **require** explicit environment variables (`DOCKER_ADMIN_USER`, `DOCKER_ADMIN_PASS`, `DOCKER_VIEWER_USER`, `DOCKER_VIEWER_PASS`) and fail safely with no predictable default password fallbacks.
- Local secret scan verified **`0` real secret hits across `507` files**.

## 5. Dependency & Container Security Summary (`v1.0.0-rc.1`)
- **Trivy `0.77.0` Frontend (`cybersentinel-ai-frontend:v1.0.0-rc.1`, Alpine `3.24.2`)**: **`0` OS vulnerabilities**.
- **Trivy `0.77.0` Backend (`cybersentinel-ai-backend:v1.0.0-rc.1`, Debian `13.8`)**: `390` OS findings (`0` Critical, **`0` fixable**); `27` Python findings (`3` Critical unfixed upstream in `chromadb==1.5.9` and `orjson==3.13.0`).
- **Docker Scout `1.28.0` Frontend**: Reduced from `18C/69H/82M/25L` (`D 33%`) to `0C/4H/2M/1L/15?` (`C 56%`) across `busybox`, `curl`, `libxslt`, and `musl`.
- **In-Container Python `3.12` OSV `pip-audit`**: Reduced from `10` packages (`22` unique advisories) to **`9` packages (`19` unique advisories / `18` distinct CVEs)** after upgrading `setuptools` to `84.2.1` inside `/opt/venv`.
- **Frontend `npm audit --omit=dev`**: `2` advisories (`react-router`/`react-router-dom 6.28.0`). No patched v6 release exists (`6.30.6` is latest v6); only breaking `react-router-dom@7.18.8` fixes them. SSR and loader `redirect()` paths are unreachable in this static SPA.
- **SBOMs**: `reports/phase8/sbom_backend_cyclonedx.json` (`308` components), `reports/phase8/sbom_frontend_spdx.json` (`101` packages), `reports/phase8/sbom_backend_python_packages.json` (`166` packages).

## 6. Vulnerability Disclosure Process
Do **not** open public GitHub issues containing active credentials, exploit payloads against live targets, or private logs.
1. Report suspected vulnerabilities privately to the repository maintainer with reproducible steps against a local `127.0.0.1` fixture.
2. Redact `GEMINI_API_KEY`, `cs_session`, `cs_csrf`, and any personal host details before sharing screenshots or logs.
3. Reference the affected release tag (`v1.0.0-rc.1`) and component.

## 7. Known Security Limitations
- **Public Internet Deployment is `BLOCKED`**: Embedded single-writer SQLite, unfixed upstream CVEs (`chromadb`, `orjson`, `pillow`), breaking major-version advisories (`langchain`/`langgraph`/`react-router-dom`), and simulation-only prototype scope.
- **Unseen Attack Generalization**: Leave-One-Capture-Day-Out `DoS` recall is `1.30%` (`AUC 0.02599`); do not rely on the ML pipeline as a zero-day detector.
- **Private Single-Host Deployment (`CONDITIONAL`)**: Requires TLS certificates, explicit `TRUSTED_HOSTS`/`CORS_ALLOWED_ORIGINS`, `AUTH_STRICT=true`/`CSRF_STRICT=true`, and disabling/rotating any local verification accounts (`docker_admin`, `docker_viewer`).
