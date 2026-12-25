"""Local PBKDF2 Authentication and Role-Based Access Control (delegates to security.auth and security.session_manager)."""

from __future__ import annotations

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
from security.session_manager import resolve_token, revoke_token

__all__ = [
    "VALID_ROLES",
    "authenticate_user",
    "bootstrap_admin",
    "count_users",
    "create_user",
    "get_lockout_status",
    "init_auth_tables",
    "reset_lockout",
    "resolve_token",
    "revoke_token",
]
