"""Hardened PBKDF2 authentication, atomic admin bootstrap, and failed-login lockout protection."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from security.audit_logger import log_security_event
from security.permissions import VALID_ROLES
from security.session_manager import ensure_session_schema, issue_session

ROOT = Path(__file__).resolve().parent.parent
_BOOTSTRAP_LOCK = threading.Lock()
MAX_FAILED_LOGINS = int(os.getenv("MAX_FAILED_LOGINS", "5"))
LOCKOUT_SECONDS = int(os.getenv("AUTH_LOCKOUT_SECONDS", "300"))


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    return db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def init_auth_tables(db_path: Optional[Path] = None) -> None:
    target = _resolve_db(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    salt_hex TEXT NOT NULL,
                    password_hash_hex TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS auth_lockouts (
                    username TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    fail_count INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT DEFAULT '',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (username, client_ip)
                );
                """
            )
    ensure_session_schema(target)


def _hash_password(password: str, salt: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return dk.hex()


def count_users(db_path: Optional[Path] = None) -> int:
    target = _resolve_db(db_path)
    init_auth_tables(target)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        return int(conn.execute("SELECT count(*) FROM users WHERE is_active=1").fetchone()[0])


def _validate_credentials_format(username: str, password: str) -> str:
    uname = str(username or "").strip()
    if len(uname) < 3 or len(uname) > 64 or not all(c.isalnum() or c in "._-@" for c in uname):
        raise ValueError("Username must be 3-64 safe characters (letters, digits, ._-@)")
    if len(password or "") < 8:
        raise ValueError("Password must be at least 8 characters")
    return uname


def bootstrap_admin(
    username: str,
    password: str,
    db_path: Optional[Path] = None,
    *,
    client_ip: str = "127.0.0.1",
) -> Dict[str, Any]:
    """Atomic first-user Administrator initialization protected by thread + SQLite BEGIN EXCLUSIVE lock."""
    target = _resolve_db(db_path)
    init_auth_tables(target)
    uname = _validate_credentials_format(username, password)
    salt = secrets.token_bytes(16)
    pw_hash = _hash_password(password, salt)
    created = _utc_now().isoformat()

    with _BOOTSTRAP_LOCK, closing(sqlite3.connect(target, timeout=20, isolation_level=None)) as conn:
        conn.execute("BEGIN EXCLUSIVE")
        try:
            existing = int(conn.execute("SELECT count(*) FROM users WHERE is_active=1").fetchone()[0])
            if existing > 0:
                conn.execute("ROLLBACK")
                raise RuntimeError("System already initialized with users; use an Administrator account to create additional users.")
            conn.execute(
                "INSERT INTO users(username, role, salt_hex, password_hash_hex, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (uname, "Administrator", salt.hex(), pw_hash, created),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            except Exception:
                pass
            raise

    log_security_event(
        event_type="auth_bootstrap",
        actor=uname,
        role="Administrator",
        client_ip=client_ip,
        endpoint="/api/auth/bootstrap",
        method="POST",
        status_code=200,
        outcome="success",
        details={"action": "bootstrap_admin"},
        db_path=target,
    )
    return {"username": uname, "role": "Administrator", "created_at": created}


def create_user(username: str, password: str, role: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    if role not in VALID_ROLES:
        raise ValueError(f"Role must be one of {sorted(VALID_ROLES)}")
    target = _resolve_db(db_path)
    init_auth_tables(target)
    uname = _validate_credentials_format(username, password)
    salt = secrets.token_bytes(16)
    pw_hash = _hash_password(password, salt)
    created = _utc_now().isoformat()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO users(username, role, salt_hex, password_hash_hex, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (uname, role, salt.hex(), pw_hash, created),
            )
            if cur.rowcount == 0:
                raise ValueError(f"User '{uname}' already exists")
    return {"username": uname, "role": role, "created_at": created}


def get_lockout_status(username: str, client_ip: str = "127.0.0.1", db_path: Optional[Path] = None) -> Dict[str, Any]:
    target = _resolve_db(db_path)
    init_auth_tables(target)
    uname = str(username or "").strip()
    now_iso = _utc_now().isoformat()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT fail_count, locked_until FROM auth_lockouts WHERE username=? AND client_ip=?",
            (uname, client_ip),
        ).fetchone()
        if not row:
            return {"locked": False, "fail_count": 0, "locked_until": ""}
        locked_until = str(row["locked_until"] or "")
        is_locked = bool(locked_until and locked_until > now_iso)
        return {"locked": is_locked, "fail_count": int(row["fail_count"] or 0), "locked_until": locked_until}


def reset_lockout(username: str, client_ip: str = "127.0.0.1", db_path: Optional[Path] = None) -> None:
    target = _resolve_db(db_path)
    init_auth_tables(target)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.execute("DELETE FROM auth_lockouts WHERE username=? AND client_ip=?", (str(username or "").strip(), client_ip))


def _record_failed_attempt(username: str, client_ip: str, target: Path) -> Dict[str, Any]:
    uname = str(username or "").strip() or "unknown"
    now_dt = _utc_now()
    now_iso = now_dt.isoformat()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT fail_count, locked_until FROM auth_lockouts WHERE username=? AND client_ip=?",
            (uname, client_ip),
        ).fetchone()
        prev_count = int(row["fail_count"]) if row else 0
        # If prior lockout already expired, reset counter cleanly before counting new failure.
        if row and row["locked_until"] and str(row["locked_until"]) <= now_iso:
            prev_count = 0
        new_count = prev_count + 1
        locked_until = ""
        if new_count >= MAX_FAILED_LOGINS:
            locked_until = (now_dt + timedelta(seconds=LOCKOUT_SECONDS)).isoformat()
        with conn:
            conn.execute(
                """
                INSERT INTO auth_lockouts(username, client_ip, fail_count, locked_until, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(username, client_ip) DO UPDATE SET
                    fail_count=excluded.fail_count,
                    locked_until=excluded.locked_until,
                    updated_at=excluded.updated_at
                """,
                (uname, client_ip, new_count, locked_until, now_iso),
            )
    return {"fail_count": new_count, "locked_until": locked_until, "locked": bool(locked_until)}


def authenticate_user(
    username: str,
    password: str,
    db_path: Optional[Path] = None,
    ttl_hours: Optional[int] = None,
    *,
    client_ip: str = "127.0.0.1",
) -> Dict[str, Any]:
    target = _resolve_db(db_path)
    init_auth_tables(target)
    uname = str(username or "").strip()
    lock_status = get_lockout_status(uname, client_ip=client_ip, db_path=target)
    if lock_status["locked"]:
        log_security_event(
            event_type="auth_login_locked",
            actor=uname or "unknown",
            role="none",
            client_ip=client_ip,
            endpoint="/api/auth/login",
            method="POST",
            status_code=429,
            outcome="blocked",
            details={"locked_until": lock_status["locked_until"]},
            db_path=target,
        )
        raise PermissionError(f"Account temporarily locked after repeated failures until {lock_status['locked_until']}")

    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM users WHERE username=? AND is_active=1", (uname,)).fetchone()
        valid = False
        if row:
            expected = row["password_hash_hex"]
            salt = bytes.fromhex(row["salt_hex"])
            actual = _hash_password(password, salt)
            valid = hmac.compare_digest(actual, expected)

    if not row or not valid:
        state = _record_failed_attempt(uname, client_ip, target)
        log_security_event(
            event_type="auth_login_failed",
            actor=uname or "unknown",
            role="none",
            client_ip=client_ip,
            endpoint="/api/auth/login",
            method="POST",
            status_code=401,
            outcome="denied",
            details={"fail_count": state["fail_count"], "locked": state["locked"]},
            db_path=target,
        )
        if state["locked"]:
            raise PermissionError(f"Account temporarily locked after repeated failures until {state['locked_until']}")
        raise PermissionError("Invalid credentials")

    reset_lockout(uname, client_ip=client_ip, db_path=target)
    ttl_minutes = int(ttl_hours * 60) if ttl_hours is not None else None
    sess = issue_session(row["username"], row["role"], client_ip=client_ip, ttl_minutes=ttl_minutes, db_path=target)
    log_security_event(
        event_type="auth_login_success",
        actor=row["username"],
        role=row["role"],
        client_ip=client_ip,
        endpoint="/api/auth/login",
        method="POST",
        status_code=200,
        outcome="success",
        details={"ttl_minutes": sess["ttl_minutes"]},
        db_path=target,
    )
    return sess


def recover_admin_account(
    username: str,
    new_password: str,
    *,
    db_path: Optional[Path] = None,
    create_if_missing: bool = True,
) -> Dict[str, Any]:
    """Secure local CLI-only Administrator password recovery preserving existing DB records."""
    target = _resolve_db(db_path)
    init_auth_tables(target)
    uname = _validate_credentials_format(username, new_password)
    salt = secrets.token_bytes(16)
    pw_hash = _hash_password(new_password, salt)
    now_iso = _utc_now().isoformat()

    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        existing = conn.execute("SELECT username, role FROM users WHERE username=?", (uname,)).fetchone()
        with conn:
            if existing:
                if existing["role"] != "Administrator":
                    raise PermissionError(
                        f"Refusing recovery: account '{uname}' has role '{existing['role']}', not 'Administrator'."
                    )
                conn.execute(
                    "UPDATE users SET salt_hex=?, password_hash_hex=?, is_active=1 WHERE username=?",
                    (salt.hex(), pw_hash, uname),
                )
                action = "password_reset"
            else:
                if not create_if_missing:
                    raise KeyError(f"Administrator account '{uname}' not found.")
                conn.execute(
                    "INSERT INTO users(username, role, salt_hex, password_hash_hex, is_active, created_at) VALUES (?, 'Administrator', ?, ?, 1, ?)",
                    (uname, salt.hex(), pw_hash, now_iso),
                )
                action = "admin_provisioned"

            revoked_cur = conn.execute("DELETE FROM user_sessions WHERE username=?", (uname,))
            cleared_cur = conn.execute("DELETE FROM auth_lockouts WHERE username=?", (uname,))

    log_security_event(
        event_type="admin_password_recovery",
        actor=uname,
        role="Administrator",
        client_ip="127.0.0.1",
        endpoint="cli://deploy/scripts/recover_admin.py",
        method="CLI",
        status_code=200,
        outcome="success",
        details={
            "action": action,
            "sessions_revoked": int(revoked_cur.rowcount or 0),
            "lockouts_cleared": int(cleared_cur.rowcount or 0),
        },
        db_path=target,
    )
    return {
        "username": uname,
        "role": "Administrator",
        "action": action,
        "sessions_revoked": int(revoked_cur.rowcount or 0),
        "lockouts_cleared": int(cleared_cur.rowcount or 0),
    }
