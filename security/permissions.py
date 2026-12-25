"""Centralized RBAC roles and endpoint authorization matrix."""

from __future__ import annotations

from typing import Any, Dict, Iterable, Tuple

VALID_ROLES: Tuple[str, ...] = ("Administrator", "Security Analyst", "Viewer")
ALL_AUTHENTICATED: Tuple[str, ...] = ("Administrator", "Security Analyst", "Viewer")
ANALYST_AND_ADMIN: Tuple[str, ...] = ("Administrator", "Security Analyst")
ADMIN_ONLY: Tuple[str, ...] = ("Administrator",)

# Explicit authorization policy table exported for audit & automated RBAC verification.
AUTHORIZATION_MATRIX: Dict[str, Dict[str, Any]] = {
    "auth_public": {
        "endpoints": ["GET /api/auth/status", "POST /api/auth/bootstrap", "POST /api/auth/login", "POST /api/auth/logout"],
        "allowed_roles": ["public"],
        "allow_legacy_unbootstrapped": True,
        "notes": "Bootstrap fails atomically (409) once any active user exists; login uses lockout throttling.",
    },
    "auth_self": {
        "endpoints": ["GET /api/auth/me"],
        "allowed_roles": list(ALL_AUTHENTICATED),
        "allow_legacy_unbootstrapped": False,
        "notes": "Always requires valid authenticated session.",
    },
    "user_management": {
        "endpoints": ["POST /api/auth/users", "GET /api/auth/users", "GET /api/security/audit", "GET /api/security/status"],
        "allowed_roles": list(ADMIN_ONLY),
        "allow_legacy_unbootstrapped": False,
        "notes": "Strictly Administrator only once users exist; audit logs allowed in legacy unbootstrapped test mode only for read health if explicitly scoped.",
    },
    "monitoring_control": {
        "endpoints": ["POST /api/monitoring/start", "POST /api/monitoring/stop", "POST /api/monitoring/pause", "POST /api/monitoring/resume"],
        "allowed_roles": list(ADMIN_ONLY),
        "allow_legacy_unbootstrapped": False,
        "notes": "Collector lifecycle modifications require Administrator.",
    },
    "knowledge_and_model_mutations": {
        "endpoints": [
            "POST /api/knowledge/sync",
            "POST /api/knowledge/reindex",
            "POST /api/models/train",
            "POST /api/models/{model_version}/promote",
            "POST /api/models/rollback",
            "POST /api/jobs/download",
            "POST /api/jobs/preprocess",
            "POST /api/jobs/build-kb",
            "POST /api/jobs/train-ml",
            "POST /api/jobs/sync-knowledge",
        ],
        "allowed_roles": list(ANALYST_AND_ADMIN),
        "allow_legacy_unbootstrapped": True,
        "notes": "Protected when users are initialized; preserves local unbootstrapped dev compatibility unless CYBERSENTINEL_AUTH_STRICT=true.",
    },
    "analyst_operations": {
        "endpoints": [
            "POST /api/upload",
            "POST /api/demo",
            "POST /api/scan",
            "POST /api/incidents/{ident}/decision",
            "POST /api/incidents/{incident_id}/feedback",
            "POST /api/analyze/traffic",
            "POST /api/models/predict",
            "POST /api/investigations/start",
            "POST /api/investigations/{investigation_id}/resume",
            "POST /api/investigations/{investigation_id}/cancel",
            "POST /api/approvals/{approval_id}/decision",
            "POST /api/events/ingest",
            "POST /api/alerts/{alert_id}/acknowledge",
            "POST /api/replay/start",
            "POST /api/replay/pause",
            "POST /api/replay/resume",
            "POST /api/replay/stop",
            "POST /api/correlated-incidents/{incident_id}/lifecycle",
        ],
        "allowed_roles": list(ANALYST_AND_ADMIN),
        "allow_legacy_unbootstrapped": True,
        "notes": "Viewers receive 403 Forbidden; anonymous requests receive 401 Unauthorized once users exist.",
    },
    "read_telemetry_and_reports": {
        "endpoints": [
            "GET /api/dashboard/summary",
            "GET /api/incidents",
            "GET /api/incidents/{ident}/report",
            "GET /api/knowledge/*",
            "POST /api/knowledge/query",
            "POST /api/knowledge/search",
            "GET /api/models/*",
            "GET /api/datasets/status",
            "GET /api/agents/*",
            "GET /api/investigations/*",
            "GET /api/approvals",
            "GET /api/events/*",
            "GET /api/alerts",
            "GET /api/monitoring/status|sources|health",
            "GET /api/replay/status",
            "GET /api/reports/*",
            "GET /api/system/*",
            "GET /api/jobs/*",
        ],
        "allowed_roles": list(ALL_AUTHENTICATED),
        "allow_legacy_unbootstrapped": True,
        "notes": "Read-only access permitted for Viewer, Security Analyst, and Administrator.",
    },
}


def role_allows(role: str, allowed_roles: Iterable[str]) -> bool:
    return str(role or "").strip() in set(allowed_roles)
