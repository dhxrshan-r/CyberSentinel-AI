"""CyberSentinel AI centralized security hardening package (Subphase 7.5)."""

from security.audit_logger import (
    init_audit_table,
    list_security_audit_logs,
    log_security_event,
    prune_audit_logs,
)
from security.auth import (
    VALID_ROLES,
    authenticate_user,
    bootstrap_admin,
    count_users,
    create_user,
    get_lockout_status,
    init_auth_tables,
    reset_lockout,
)
from security.headers import configure_security_middleware, get_allowed_cors_origins
from security.input_validation import (
    MAX_BATCH_RECORDS,
    MAX_CSV_UPLOAD_BYTES,
    MAX_JSON_PAYLOAD_BYTES,
    redact_secrets,
    safe_resolve_within,
    sanitize_html_text,
    validate_csv_upload,
    validate_identifier,
    validate_outbound_url,
)
from security.permissions import AUTHORIZATION_MATRIX, role_allows
from security.rate_limiter import RATE_LIMITER, SlidingWindowRateLimiter
from security.session_manager import (
    cleanup_expired_sessions,
    get_session_ttl_minutes,
    issue_session,
    resolve_token,
    revoke_all_user_sessions,
    revoke_token,
    verify_csrf_token,
)

__all__ = [
    "AUTHORIZATION_MATRIX",
    "MAX_BATCH_RECORDS",
    "MAX_CSV_UPLOAD_BYTES",
    "MAX_JSON_PAYLOAD_BYTES",
    "RATE_LIMITER",
    "SlidingWindowRateLimiter",
    "VALID_ROLES",
    "authenticate_user",
    "bootstrap_admin",
    "cleanup_expired_sessions",
    "configure_security_middleware",
    "count_users",
    "create_user",
    "get_allowed_cors_origins",
    "get_lockout_status",
    "get_session_ttl_minutes",
    "init_audit_table",
    "init_auth_tables",
    "issue_session",
    "list_security_audit_logs",
    "log_security_event",
    "prune_audit_logs",
    "redact_secrets",
    "reset_lockout",
    "resolve_token",
    "revoke_all_user_sessions",
    "revoke_token",
    "role_allows",
    "safe_resolve_within",
    "sanitize_html_text",
    "validate_csv_upload",
    "validate_identifier",
    "validate_outbound_url",
    "verify_csrf_token",
]
