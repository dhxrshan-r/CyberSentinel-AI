"""Session token lifecycle, CSRF double-submit verification, and session cleanup."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional

ROOT = Path(__file__).resolve().parent.parent


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    return db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def get_session_ttl_minutes() -> int:
    try:
        return max(1, int(os.getenv("SESSION_TTL_MINUTES", "720")))
    except ValueError:
        return 720


def ensure_session_schema(db_path: Optional[Path] = None) -> Path:
    target = _resolve_db(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS user_sessions (
                    token_sha256 TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    csrf_token_sha256 TEXT DEFAULT '',
                    last_seen_at TEXT DEFAULT '',
                    client_ip TEXT DEFAULT '127.0.0.1'
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_expires ON user_sessions(expires_at);
                CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(username);
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(user_sessions)").fetchall()}
            if "csrf_token_sha256" not in cols:
                conn.execute("ALTER TABLE user_sessions ADD COLUMN csrf_token_sha256 TEXT DEFAULT ''")
            if "last_seen_at" not in cols:
                conn.execute("ALTER TABLE user_sessions ADD COLUMN last_seen_at TEXT DEFAULT ''")
            if "client_ip" not in cols:
                conn.execute("ALTER TABLE user_sessions ADD COLUMN client_ip TEXT DEFAULT '127.0.0.1'")
    return target


def issue_session(
    username: str,
    role: str,
    *,
    client_ip: str = "127.0.0.1",
    ttl_minutes: Optional[int] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    target = ensure_session_schema(db_path)
    cleanup_expired_sessions(target)
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    csrf_hash = hashlib.sha256(csrf_token.encode("utf-8")).hexdigest()
    ttl = ttl_minutes if ttl_minutes is not None else get_session_ttl_minutes()
    now_dt = _utc_now()
    exp_iso = (now_dt + timedelta(minutes=max(1, int(ttl)))).isoformat()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO user_sessions
                (token_sha256, username, role, expires_at, created_at, csrf_token_sha256, last_seen_at, client_ip)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (tok_hash, username, role, exp_iso, now_dt.isoformat(), csrf_hash, now_dt.isoformat(), client_ip),
            )
    return {
        "access_token": raw_token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
        "username": username,
        "role": role,
        "expires_at": exp_iso,
        "ttl_minutes": ttl,
    }


def resolve_token(raw_token: str, db_path: Optional[Path] = None) -> Optional[Dict[str, str]]:
    if not raw_token:
        return None
    target = ensure_session_schema(db_path)
    tok_hash = hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()
    now_iso = _utc_now().isoformat()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT username, role, expires_at, csrf_token_sha256 FROM user_sessions WHERE token_sha256=?",
            (tok_hash,),
        ).fetchone()
        if not row or str(row["expires_at"]) < now_iso:
            return None
        with conn:
            conn.execute("UPDATE user_sessions SET last_seen_at=? WHERE token_sha256=?", (now_iso, tok_hash))
        return {
            "username": row["username"],
            "role": row["role"],
            "expires_at": row["expires_at"],
            "csrf_token_sha256": row["csrf_token_sha256"] or "",
        }


def verify_csrf_token(raw_token: str, header_csrf: Optional[str], cookie_csrf: Optional[str], db_path: Optional[Path] = None) -> bool:
    """Validate CSRF token for cookie-authenticated mutations."""
    if not header_csrf or not raw_token:
        return False
    hdr_clean = header_csrf.strip()
    if cookie_csrf and not hmac.compare_digest(hdr_clean, cookie_csrf.strip()):
        return False
    sess = resolve_token(raw_token, db_path=db_path)
    if not sess:
        return False
    expected_hash = sess.get("csrf_token_sha256") or ""
    if not expected_hash:
        return True
    actual_hash = hashlib.sha256(hdr_clean.encode("utf-8")).hexdigest()
    return hmac.compare_digest(actual_hash, expected_hash)


def revoke_token(raw_token: str, db_path: Optional[Path] = None) -> None:
    if not raw_token:
        return
    target = ensure_session_schema(db_path)
    tok_hash = hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.execute("DELETE FROM user_sessions WHERE token_sha256=?", (tok_hash,))


def revoke_all_user_sessions(username: str, db_path: Optional[Path] = None) -> int:
    target = ensure_session_schema(db_path)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            cur = conn.execute("DELETE FROM user_sessions WHERE username=?", (username.strip(),))
            return int(cur.rowcount or 0)


def cleanup_expired_sessions(db_path: Optional[Path] = None) -> int:
    target = ensure_session_schema(db_path)
    now_iso = _utc_now().isoformat()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            cur = conn.execute("DELETE FROM user_sessions WHERE expires_at < ?", (now_iso,))
            return int(cur.rowcount or 0)
