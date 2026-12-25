# CyberSentinel AI — Security Policy

## Scope & Intended Use
CyberSentinel AI is a defensive cybersecurity investigation, threat-intelligence RAG, and simulation-only SIEM prototype designed for **authorized local environments, research, and controlled demonstrations**. All response recommendations enforce `executed=False` and require human review.

## Security Architecture Highlights
- PBKDF2-HMAC-SHA256 (200,000 iterations, random 16-byte salt) credential hashing; zero default admin passwords (`/api/auth/bootstrap` single-use).
- Failed login lockout (`5` failures -> `300s`), session TTL (`720m` dev / `60m` prod template), CSRF double-submit header checks (`X-CSRF-Token`), and sliding-window rate limits.
- `TrustedHostMiddleware`, strict CORS allowlists, CSP/XFO/nosniff headers, sanitized 500 error responses, SSRF URL allowlists, ZipSlip extraction validation, and SHA-256 ML artifact verification.

## Reporting a Vulnerability
Do **not** open public GitHub issues containing active credentials, exploit payloads against live targets, or private host logs.
- Report findings privately to the repository maintainer with steps to reproduce against a local test fixture (`127.0.0.1`).
- Ensure all screenshots or logs redact `GEMINI_API_KEY`, `cs_session`, and `cs_csrf` tokens before submission.
